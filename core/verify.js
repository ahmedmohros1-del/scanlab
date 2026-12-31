/* SHA-256 and signature verification via WebCrypto (browser + Node). */
(function (root) {
  'use strict';
  function hex(buf) {
    var b = new Uint8Array(buf), s = '';
    for (var i = 0; i < b.length; i++) s += ('0' + b[i].toString(16)).slice(-2);
    return s;
  }
  function sha256(bytes) {
    return root.crypto.subtle.digest('SHA-256', bytes).then(hex);
  }
  function paramsFor(alg) {
    switch (alg) {
      case 0x0103: return { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
      case 0x0104: return { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-512' };
      case 0x0101: return { name: 'RSA-PSS', hash: 'SHA-256', saltLength: 32 };
      case 0x0102: return { name: 'RSA-PSS', hash: 'SHA-512', saltLength: 64 };
      case 0x0105: return { name: 'ECDSA', hash: 'SHA-256' };
      case 0x0106: return { name: 'ECDSA', hash: 'SHA-512' };
      default: return null;
    }
  }
  function verifyScheme(signer) {
    if (!signer || !signer.sigs.length || !signer.pubKey || !signer.pubKey.length) return Promise.resolve(null);
    var rec = signer.sigs[0], params = paramsFor(rec.alg);
    if (!params) return Promise.resolve(null);
    return root.crypto.subtle.importKey('spki', signer.pubKey, params, false, ['verify'])
      .then(function (key) { return root.crypto.subtle.verify(params, key, rec.sig, signer.signedData); })
      .catch(function () { return null; });
  }
  function enrich(bytes, sig) {
    var jobs = [
      sig.certBytes ? sha256(sig.certBytes) : Promise.resolve(null),
      sig.v1CertBytes ? sha256(sig.v1CertBytes) : Promise.resolve(null),
      verifyScheme(sig.v2signer)
    ];
    return Promise.all(jobs).then(function (res) {
      sig.fingerprintHex = res[0];
      sig.v1FingerprintHex = res[1];
      sig.v2Verified = res[2];
      return sig;
    });
  }
  root.SL = root.SL || {};
  root.SL.verify = { sha256: sha256, enrich: enrich, hex: hex };
})(typeof globalThis !== 'undefined' ? globalThis : this);
