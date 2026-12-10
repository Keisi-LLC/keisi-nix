// keisi-hub approve page: "Download and check the binary" asks the hub to
// prepare the approval (POST .../prepare) and reloads, so the page shows
// what will be signed; "Approve with security key" signs the challenge the
// page shows and posts the assertion (POST .../approve). Any refusal goes to
// the review page, where the reason is shown. textContent only.
'use strict';
(function () {
  var msg = document.getElementById('msg');
  var csrf = document.querySelector('meta[name="csrf"]').content;
  var id = document.querySelector('meta[name="review"]').content;
  if (!/^[0-9a-f]{32}$/.test(id)) return;
  var reviewURL = '/review/' + id;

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
  function post(path, body) {
    return fetch(reviewURL + path, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
      body: JSON.stringify(body)
    }).then(function (r) { return r.json(); });
  }

  var prep = document.getElementById('prepare');
  if (prep) {
    prep.addEventListener('click', function () {
      prep.disabled = true;
      say('Checking the tag and the server, then downloading the build. This can take a minute.');
      post('/prepare', {}).then(function (d) {
        if (d && d.ok === true) { location.reload(); return; }
        say('Refused. Opening the reason.');
        location.assign(reviewURL);
      }).catch(function () { prep.disabled = false; say('The hub cannot be reached. Try again.'); });
    });
  }

  var btn = document.getElementById('approve');
  var key = document.getElementById('key');
  if (!btn || !key) return;
  var notAfter = parseInt(key.dataset.notafter, 10);
  var cd = document.getElementById('countdown');
  function tick() {
    var left = notAfter - Math.floor(Date.now() / 1000);
    if (left <= 0) { cd.textContent = 'This approval has expired. Reload the page and download the binary again.'; btn.disabled = true; return; }
    cd.textContent = 'Valid for ' + Math.floor(left / 60) + ' min ' + (left % 60) + ' s more.';
    setTimeout(tick, 1000);
  }
  tick();
  if (!window.PublicKeyCredential || !navigator.credentials) { say('This browser cannot use security keys (WebAuthn).'); btn.disabled = true; return; }
  var creds = Array.prototype.map.call(key.querySelectorAll('span[data-cred]'), function (s) {
    return { type: 'public-key', id: fromB64u(s.dataset.cred) };
  });
  btn.addEventListener('click', function () {
    btn.disabled = true;
    say('Hold your key to the phone, or touch it.' + (key.dataset.uv === 'required' ? ' Then enter its PIN when the browser asks.' : ''));
    // Straight from the tap: Safari needs a user gesture for WebAuthn.
    navigator.credentials.get({
      publicKey: {
        challenge: fromB64u(key.dataset.challenge),
        rpId: key.dataset.rpid,
        allowCredentials: creds,
        userVerification: key.dataset.uv,
        timeout: 120000
      }
    }).then(function (cred) {
      var r = cred.response;
      say('Signed. Sending the deploy.');
      return post('/approve', {
        credentialId: toB64u(cred.rawId), authenticatorData: toB64u(r.authenticatorData),
        clientDataJSON: toB64u(r.clientDataJSON), signature: toB64u(r.signature)
      }).then(function (d) {
        if (d && d.ok === true && /^[0-9a-f]{32}$/.test(d.job)) { location.assign('/job/' + d.job); return; }
        say('Refused. Opening the reason.');
        location.assign(reviewURL);
      });
    }, function (e) {
      btn.disabled = false;
      var n = (e && e.name) || 'error';
      say(n === 'NotAllowedError' ? 'The key was not used, or the request was cancelled. Nothing was signed; tap to try again.'
        : 'The browser refused (' + n + '). Nothing was signed; tap to try again.');
    }).catch(function () { say('The hub cannot be reached. Open the review page to see what happened.'); });
  });
})();
