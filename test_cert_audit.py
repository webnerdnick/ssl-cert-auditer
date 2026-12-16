import datetime as dt
import os
import shutil
import struct
import tempfile
import unittest

import cert_audit as ca

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
except ImportError:  # pragma: no cover
    x509 = None


def make_cert(cn, days_valid, *, start_offset=-1, ca=False, sans=True, key=None, issuer=None):
    key = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.utcnow()
    b = (x509.CertificateBuilder()
         .subject_name(name)
         .issuer_name(issuer[0] if issuer else name)
         .public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(now + dt.timedelta(days=start_offset))
         .not_valid_after(now + dt.timedelta(days=days_valid))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
    cert = b.sign(issuer[1] if issuer else key, hashes.SHA256())
    return cert, key


def stat_mode(path):
    return os.stat(path).st_mode & 0o777


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def key_pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


@unittest.skipIf(x509 is None, "cryptography not installed")
class AuditTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def write(self, name, data, mode=0o644):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as fh:
            fh.write(data)
        os.chmod(path, mode)
        return path

    def scan(self, *extra):
        opts = ca.build_parser().parse_args([self.dir, "--no-probe", "--no-configs", *extra])
        opts.max_size *= 1024 * 1024
        return ca.Scanner(opts).run()

    def by_title(self, report, kind):
        return {f.title: f for f in report.findings if f.kind == kind}

    def msgs(self, f, sev=None):
        return [m for s, m in f.issues if sev is None or s == sev]

    def test_expiry_severity_and_dedupe(self):
        root, rk = make_cert("Root", 3000, ca=True, sans=False)
        iss = (root.subject, rk)
        expired, _ = make_cert("old.test", -5, start_offset=-30, issuer=iss)
        soon, _ = make_cert("soon.test", 3, issuer=iss)
        warn, _ = make_cert("warn.test", 20, issuer=iss)
        ok, _ = make_cert("ok.test", 200, issuer=iss)
        self.write("a.pem", pem(expired) + pem(soon))
        self.write("b.crt", pem(warn) + pem(ok))
        self.write("dup.crt", pem(ok))
        certs = self.by_title(self.scan(), "cert")
        self.assertEqual(certs["old.test"].severity, ca.SEV_CRIT)
        self.assertTrue(any("Expired" in m for m in self.msgs(certs["old.test"])))
        self.assertEqual(certs["soon.test"].severity, ca.SEV_CRIT)
        self.assertEqual(certs["warn.test"].severity, ca.SEV_WARN)
        self.assertEqual(certs["ok.test"].severity, ca.SEV_OK)
        self.assertEqual(len(certs["ok.test"].locations), 2)

    def test_der_and_not_yet_valid(self):
        future, _ = make_cert("future.test", 400, start_offset=10)
        self.write("f.der", future.public_bytes(serialization.Encoding.DER))
        f = self.by_title(self.scan(), "cert")["future.test"]
        self.assertTrue(any("Not yet valid" in m for m in self.msgs(f, ca.SEV_WARN)))

    def test_key_matching_and_permissions(self):
        cert, key = make_cert("svc.test", 100)
        self.write("svc.crt", pem(cert))
        self.write("svc.key", key_pem(key), mode=0o644)
        self.write("orphan.key", key_pem(rsa.generate_private_key(65537, 2048)), mode=0o600)
        r = self.scan()
        keys = self.by_title(r, "key")
        self.assertTrue(any("world-readable" in m for m in self.msgs(keys["svc.key"], ca.SEV_CRIT)))
        self.assertEqual(len(keys["svc.key"].info["matching_certs"]), 1)
        self.assertIn("No matching certificate found on this system", self.msgs(keys["orphan.key"]))
        self.assertEqual(self.by_title(r, "cert")["svc.test"].info["private_keys"],
                         [os.path.join(self.dir, "svc.key")])

    def test_self_signed_leaf_and_issuer_lookup(self):
        root, root_key = make_cert("Root CA", 3000, ca=True, sans=False)
        leaf, _ = make_cert("leaf.test", 100, issuer=(root.subject, root_key))
        ss, _ = make_cert("selfsigned.test", 100)
        self.write("root.pem", pem(root))
        self.write("leaf.pem", pem(leaf))
        self.write("ss.pem", pem(ss))
        certs = self.by_title(self.scan(), "cert")
        self.assertEqual(certs["Root CA"].severity, ca.SEV_OK)
        self.assertTrue(certs["leaf.test"].info["issuer_found"])
        self.assertTrue(any("Self-signed" in m for m in self.msgs(certs["selfsigned.test"])))

    def test_bundle_members_hidden_but_bundle_flagged(self):
        blob = b"".join(pem(make_cert(f"ca{i}", -1 if i == 0 else 500, start_offset=-10,
                                      ca=True, sans=False)[0]) for i in range(ca.BUNDLE_MIN_CERTS))
        self.write("cacert.pem", blob)
        r = self.scan()
        bundle = self.by_title(r, "bundle")["cacert.pem"]
        self.assertEqual(bundle.info["cert_count"], ca.BUNDLE_MIN_CERTS)
        self.assertEqual(bundle.info["expired_count"], 1)
        self.assertEqual(bundle.severity, ca.SEV_WARN)
        self.assertEqual(ca.visible_findings(r, show_trust=False), [bundle])

    def test_jks_certificates_extracted(self):
        cert, _ = make_cert("jks.test", 100)
        der = cert.public_bytes(serialization.Encoding.DER)
        alias = b"mycert"
        jks = struct.pack(">III", 0xFEEDFEED, 2, 1)
        jks += struct.pack(">I", 2) + struct.pack(">H", len(alias)) + alias + b"\0" * 8
        jks += struct.pack(">H", 5) + b"X.509" + struct.pack(">I", len(der)) + der
        self.write("store.jks", jks)
        r = self.scan()
        f = self.by_title(r, "cert")["jks.test"]
        self.assertEqual(f.locations[0]["alias"], "mycert")
        self.assertIn("store.jks", self.by_title(r, "keystore"))

    def test_missing_config_reference(self):
        opts = ca.build_parser().parse_args([self.dir, "--no-probe"])
        opts.max_size *= 1024 * 1024
        s = ca.Scanner(opts)
        missing = os.path.join(self.dir, "gone.pem")
        s.refs[missing] = {"/etc/nginx/site.conf:12"}
        s.resolve_refs()
        s.evaluate(dt.datetime.now(ca.UTC))
        f = s.findings["missing:" + missing]
        self.assertEqual(f.severity, ca.SEV_WARN)
        self.assertEqual(f.info["referenced_by"], ["/etc/nginx/site.conf:12"])

    def _replacement_setup(self, new_key=False):
        root, rk = make_cert("Root", 3000, ca=True, sans=False)
        old, old_key = make_cert("app.test", 5, issuer=(root.subject, rk))
        self.write("app.crt", pem(old))
        self.write("fullchain.pem", pem(old) + b"\n" + pem(root))
        self.write("combined.pem", pem(old) + b"\n" + key_pem(old_key), mode=0o640)
        self.write("app.key", key_pem(old_key), mode=0o600)
        nkey = rsa.generate_private_key(65537, 2048) if new_key else old_key
        new, _ = make_cert("app.test", 365, key=nkey, issuer=(root.subject, rk))
        newdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, newdir)
        cert_file = os.path.join(newdir, "new.pem")
        with open(cert_file, "wb") as fh:
            fh.write(pem(new) + pem(root))
        key_file = os.path.join(newdir, "new.key")
        with open(key_file, "wb") as fh:
            fh.write(key_pem(nkey))
        report = self.scan()
        target = ca.find_cert(report, os.path.join(self.dir, "app.crt"))
        return report, target, cert_file, key_file, new, nkey, newdir

    def test_replace_requires_matching_key(self):
        report, target, cert_file, _k, *_ = self._replacement_setup(new_key=True)
        plan = ca.build_plan(report, target, cert_file)
        self.assertTrue(plan.blocked)
        self.assertEqual(ca.apply_plan(plan)[1], False)

    def test_replace_rewrites_layouts_and_keys(self):
        report, target, cert_file, key_file, new, nkey, newdir = self._replacement_setup(new_key=True)
        plan = ca.build_plan(report, target, cert_file, key_file, backup_dir=newdir)
        self.assertFalse(plan.blocked, plan.checks)
        results, ok = ca.apply_plan(plan)
        self.assertTrue(ok, results)
        new_der = new.public_bytes(serialization.Encoding.DER)
        new_spki = ca.parse_cert(new_der)["spki_sha256"]

        def blocks(name):
            with open(os.path.join(self.dir, name), "rb") as fh:
                return list(ca.pem_blocks(fh.read()))

        self.assertEqual([b[1] for b in blocks("app.crt")], [new_der])
        self.assertEqual(len(blocks("fullchain.pem")), 2)
        self.assertEqual(blocks("fullchain.pem")[0][1], new_der)
        combo = blocks("combined.pem")
        self.assertEqual(combo[0][1], new_der)
        self.assertEqual(ca.parse_private_key(combo[1][2], combo[1][0], True, False)["spki_sha256"], new_spki)
        key = blocks("app.key")[0]
        self.assertEqual(ca.parse_private_key(key[2], key[0], True, False)["spki_sha256"], new_spki)
        self.assertEqual(stat_mode(os.path.join(self.dir, "combined.pem")), 0o640)
        self.assertEqual(stat_mode(os.path.join(self.dir, "app.key")), 0o600)

    def test_replace_rolls_back_when_file_changed(self):
        report, target, cert_file, *_ , newdir = self._replacement_setup()
        plan = ca.build_plan(report, target, cert_file, backup_dir=newdir)
        self.assertFalse(plan.blocked, plan.checks)
        originals = {}
        for t in plan.active:
            with open(t.path, "rb") as fh:
                originals[t.path] = fh.read()
        last = plan.active[-1].path
        with open(last, "ab") as fh:
            fh.write(b"\n# edited\n")
        originals[last] += b"\n# edited\n"
        results, ok = ca.apply_plan(plan)
        self.assertFalse(ok)
        for path, data in originals.items():
            with open(path, "rb") as fh:
                self.assertEqual(fh.read(), data, path)

    def test_filter_exclusions_phrases_and_paths(self):
        f = ca.Finding(kind="cert", title="app.example.com",
                       info={"subject": "CN=app.example.com,O=Acme Corp", "issuer": "CN=Test CA",
                             "sans": ["DNS:app.example.com"], "sha256": "ab" * 32, "is_ca": False},
                       locations=[{"type": "file", "path": "/home/u/esp-idf/a.pem"},
                                  {"type": "file", "path": "/etc/ssl/app.pem"}])

        def m(expr):
            return ca.filter_match(f, ca.parse_filter(expr))

        self.assertTrue(m('"acme corp" example'))
        self.assertFalse(m('-"acme corp"'))
        self.assertFalse(m("!example"))
        self.assertTrue(m("-issuer:acme"))
        self.assertFalse(m("issuer:acme"))
        self.assertTrue(m("-path:esp-idf"))  # still has a copy in /etc/ssl
        self.assertFalse(m("-path:esp-idf -path:/etc/"))
        self.assertFalse(m("path:/opt"))
        self.assertTrue(m("type:cert -type:ca sev:ok"))
        self.assertEqual(ca.preferred_locations(f, ca.parse_filter("-path:esp-idf"))[0]["path"],
                         "/etc/ssl/app.pem")

    @unittest.skipIf(ca.OPENSSL is None, "openssl CLI not installed")
    def test_openssl_fallback_matches_cryptography(self):
        cert, _ = make_cert("fallback.test", 42)
        der = cert.public_bytes(serialization.Encoding.DER)
        a, b = ca.parse_cert_crypto(der), ca.parse_cert_openssl(der)
        for k in ("subject_cn", "not_after", "not_before", "sans", "is_ca", "key_bits",
                  "sig_hash", "sha256", "self_signed"):
            self.assertEqual(a[k], b[k], k)
        self.assertEqual(int(a["serial"], 16), int(b["serial"], 16))


if __name__ == "__main__":
    unittest.main()
