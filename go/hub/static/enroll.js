// keisi-hub enrolment: makes a credential on a security key (ES256,
// attestation none) and asks the hub for the configuration lines. The hub
// stores nothing. Messages are set with textContent only.
'use strict';
(function () {
  var msg = document.getElementById('msg');
  var btn = document.getElementById('create');
  var cfg = document.getElementById('cfg');
  var nameIn = document.getElementById('name');

  function say(t) { msg.textContent = t; }
  function toB64u(buf) {
    var b = new Uint8Array(buf), s = '';
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function rand(n) { var b = new Uint8Array(n); crypto.getRandomValues(b); return b; }

  if (!window.PublicKeyCredential || !navigator.credentials) {
    say('This browser cannot use security keys (WebAuthn).');
    btn.disabled = true;
    return;
  }
  btn.addEventListener('click', function () {
    var name = nameIn.value;
    if (!/^[a-z0-9-]{1,32}$/.test(name)) { say('The name must be 1 to 32 of a-z, 0-9 and -.'); return; }
    btn.disabled = true;
    say('Hold your key to the phone, or touch it.' + (cfg.dataset.uv === 'required' ? ' Then set or enter its PIN when the browser asks.' : ''));
    navigator.credentials.create({
      publicKey: {
        rp: { id: cfg.dataset.rpid, name: 'keisi-hub' },
        user: { id: rand(16), name: name, displayName: name },
        challenge: rand(32),
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        attestation: 'none',
        // A hardware key, not a synced passkey: the servers refuse those.
        authenticatorSelection: { authenticatorAttachment: 'cross-platform', residentKey: 'discouraged', requireResidentKey: false, userVerification: cfg.dataset.uv },
        hints: ['security-key'],
        timeout: 120000
      }
    }).then(function (cred) {
      var r = cred.response, body = { name: name, credentialId: toB64u(cred.rawId), publicKey: '', attestationObject: '' };
      // Both: the hub reads the flags (a synced passkey is refused) and the
      // key from the attestationObject, and checks getPublicKey() against it.
      var spki = (typeof r.getPublicKey === 'function') ? r.getPublicKey() : null;
      if (spki) body.publicKey = toB64u(spki);
      body.attestationObject = toB64u(r.attestationObject);
      return fetch('/enroll/parse', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
        .then(function (res) { return res.json(); })
        .then(function (d) {
          btn.disabled = false;
          if (!d || d.ok !== true) {
            var code = (d && d.code) || 'error';
            if (code === 'synced') say('This key says the credential can be backed up: a synced passkey (iCloud Keychain, a phone or a password manager). The servers refuse those. Use a security key whose credentials cannot be backed up.');
            else if (code === 'no-uv') say('The key did not verify a PIN. Set a PIN on the key and try again.');
            else say('The hub could not read this key (' + code + '). Only ES256 (P-256) hardware keys work.');
            return;
          }
          document.getElementById('nix').textContent = d.nix;
          document.getElementById('line').textContent = d.line;
          document.getElementById('out').hidden = false;
          say('Done. Add the lines below to the configuration; the key works after the rebuild.');
        });
    }, function (e) {
      btn.disabled = false;
      say('The browser refused (' + ((e && e.name) || 'error') + '). Tap to try again.');
    }).catch(function () { btn.disabled = false; say('The hub cannot be reached.'); });
  });
})();
