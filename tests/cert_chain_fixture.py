"""Temporary test CA, intermediate and leaf. Only the dry-run process trusts this CA."""
import os
import subprocess


def issue_chain(openssl, leaf, key, name='fixture.test', *, reuse_key=False):
    base = leaf.parent
    ca = base / 'ca.crt'
    intermediate = base / 'issuer.crt'
    issuer_key = base / 'issuer.key'
    new_key = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes']

    def run(*args):
        subprocess.run([openssl, *args], cwd=base, timeout=15, check=True, capture_output=True)

    def sign(path, signer, signing_key, args, subject, ext):
        csr = path.with_suffix('.csr')
        extensions = path.with_suffix('.ext')
        extensions.write_text(ext + '\n', encoding='ascii')
        run('req', '-new', *args, '-subj', '/CN=' + subject, '-out', csr)
        run('x509', '-req', '-in', csr, '-CA', signer, '-CAkey', signing_key, '-CAcreateserial',
            '-days', '1', '-extfile', extensions, '-out', path)

    if not reuse_key:
        run('req', '-x509', *new_key, '-days', '1', '-subj', '/CN=Fixture CA',
            '-addext', 'basicConstraints=critical,CA:TRUE', '-keyout', base / 'ca.key', '-out', ca)
        sign(intermediate, ca, base / 'ca.key', [*new_key, '-keyout', issuer_key], 'Issuer',
             'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign')
    args = ['-key', key] if reuse_key else [*new_key, '-keyout', key]
    sign(leaf, intermediate, issuer_key, args, name,
         'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:' + name)
    return leaf.read_bytes() + intermediate.read_bytes(), dict(os.environ, SSL_CERT_FILE=str(ca))
