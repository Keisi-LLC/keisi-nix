// keisi-hub sign-in: a WebAuthn assertion by an enrolled security key over
// a single-use challenge from POST /login/begin. Messages are set with
// textContent only.
'use strict';
(function () {
  var msg = document.getElementById('msg');
  var btn = document.getElementById('signin');
  var pending = null;

  function say(t) { msg.textContent = t; }
  function fromB64u(s) {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = atob(s), b = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
    return b;
  }
  function toB64u(buf) {
    var b = new Uint8Array(buf), s = '';
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function explain(e) {
    var n = (e && e.name) || '';
    if (n === 'NotAllowedError') return 'The key was not used, or the request was cancelled or timed out. Tap the button to try again.';
    if (n === 'SecurityError') return 'The browser refused: this page is not on the hub\'s configured address.';
    if (n === 'InvalidStateError') return 'This key is not enrolled on the hub.';
    return 'The browser refused (' + n + '). Tap the button to try again.';
  }

  function begin() {
    btn.disabled = true;
    fetch('/login/begin', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}', credentials: 'same-origin' })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        if (!d || d.ok !== true) { say('The hub would not start a sign-in. Wait a minute and reload.'); return; }
        pending = d;
        pending.at = Date.now();
        btn.disabled = false;
      })
      .catch(function () { say('The hub cannot be reached. Reload to try again.'); });
  }

  btn.addEventListener('click', function () {
    if (!pending || Date.now() - pending.at > 240000) { say('The sign-in request expired; getting a new one. Tap again.'); begin(); return; }
    var p = pending;
    pending = null;
    btn.disabled = true;
    say('Hold your key to the phone, or touch it.' + (p.userVerification === 'required' ? ' Then enter its PIN when the browser asks.' : ''));
    // Called straight from the tap, so Safari counts it as a user gesture.
    navigator.credentials.get({
      publicKey: {
        challenge: fromB64u(p.challenge),
        rpId: p.rpId,
        allowCredentials: p.credentialIds.map(function (id) { return { type: 'public-key', id: fromB64u(id) }; }),
        userVerification: p.userVerification,
        timeout: 120000
      }
    }).then(function (cred) {
      var r = cred.response;
      return fetch('/login/finish', {
        method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          id: p.id, credentialId: toB64u(cred.rawId), authenticatorData: toB64u(r.authenticatorData),
          clientDataJSON: toB64u(r.clientDataJSON), signature: toB64u(r.signature)
        })
      }).then(function (res) { return res.json(); }).then(function (d) {
        if (d && d.ok === true) { say('Signed in.'); location.assign('/'); return; }
        say('The hub refused this key. Is it enrolled? Tap to try again.');
        begin();
      });
    }, function (e) { say(explain(e)); begin(); })
      .catch(function () { say('The hub cannot be reached. Tap to try again.'); begin(); });
  });

  if (!window.PublicKeyCredential || !navigator.credentials) {
    say('This browser cannot use security keys (WebAuthn).');
    return;
  }
  begin();
})();
