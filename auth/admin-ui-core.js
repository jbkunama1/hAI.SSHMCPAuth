var app = document.getElementById('app');

function esc(s) {
  var d = document.createElement('div');
  d.textContent = s == null ? '' : String(s);
  return d.innerHTML;
}

function showError(id, text) {
  var el = document.getElementById(id);
  el.textContent = text;
  el.style.display = 'block';
}

function loginScreen() {
  app.innerHTML = `<form class='login'>
    <h1>SSH Alias Registry</h1>
    <p class='sub'>Admin-Zugang &ndash; Passwort eingeben.</p>
    <label for='pw'>Passwort</label>
    <input type='password' id='pw' autofocus>
    <p style='margin-top:16px'><button type='submit'>Anmelden</button></p>
    <p class='err' id='loginErr' style='display:none'></p>
  </form>`;
  app.querySelector('form').onsubmit = function (ev) {
    ev.preventDefault();
    fetch('/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: document.getElementById('pw').value }),
    }).then(function (r) {
      if (r.ok) load();
      else showError('loginErr', r.status === 429 ? 'Zu viele Versuche - bitte spaeter erneut versuchen.' : 'Falsches Passwort.');
    });
  };
}

function rowHtml(a) {
  return `<tr>
    <td class='mono'>${esc(a.alias)}</td>
    <td>${esc(a.host)}:${esc(a.port)}</td>
    <td>${esc(a.username)}</td>
    <td>${a.hasPassword ? `<span class='badge'>pw</span> ` : ''}${a.hasKeyPath ? `<span class='badge key'>key</span>` : ''}</td>
    <td><button class='ghost' data-edit='${esc(a.alias)}'>Bearbeiten</button> <button class='danger' data-del='${esc(a.alias)}'>L&ouml;schen</button></td>
  </tr>`;
}
