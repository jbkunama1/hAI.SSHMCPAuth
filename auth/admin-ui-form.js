function showForm(alias) {
  var isEdit = !!alias;
  app.innerHTML = `${isEdit ? `<p><button class='ghost' id='back'>&larr; Zur&uuml;ck</button></p>` : ''}
  <form id='entryForm'>
    <h1>${isEdit ? 'Alias bearbeiten: ' + esc(alias) : 'Neuer Alias'}</h1>
    <div class='row'>
      <div><label for='fName'>Alias</label><input id='fName' class='mono' placeholder='ssh3' ${isEdit ? 'disabled' : ''}></div>
      <div class='w1'><label for='fHost'>Host</label><input id='fHost' placeholder='10.0.0.13'></div>
      <div><label for='fPort'>Port</label><input id='fPort' type='number' value='22' min='1' max='65535'></div>
      <div><label for='fUser'>Username</label><input id='fUser' placeholder='root'></div>
    </div>
    <div class='row'>
      <div><label for='fPass'>Passwort (leer lassen = behalten)</label><input id='fPass' type='password' autocomplete='new-password'></div>
      <div><label for='fKey'>Key-Pfad (optional, ersetzt Passwort)</label><input id='fKey' class='mono' placeholder='/keys/id_ed25519'></div>
    </div>
    <p style='margin-top:16px'><button type='submit'>Speichern</button></p>
    <p class='err' id='formErr' style='display:none'></p>
  </form>`;

  if (isEdit) {
    document.getElementById('back').onclick = load;
    fetch('/api/aliases/' + encodeURIComponent(alias)).then(function (r) {
      return r.json();
    }).then(function (a) {
      document.getElementById('fHost').value = a.host || '';
      document.getElementById('fPort').value = a.port || 22;
      document.getElementById('fUser').value = a.username || '';
    });
  }

  document.getElementById('entryForm').onsubmit = function (ev) {
    ev.preventDefault();
    var payload = {
      host: document.getElementById('fHost').value,
      port: document.getElementById('fPort').value,
      username: document.getElementById('fUser').value,
    };
    var pw = document.getElementById('fPass').value;
    var key = document.getElementById('fKey').value;
    if (pw !== '') payload.password = pw;
    if (key !== '') payload.key_path = key;
    var name = isEdit ? alias : document.getElementById('fName').value.trim();
    fetch('/api/aliases/' + encodeURIComponent(name), {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }).then(function (r) {
      if (r.ok) return load();
      return r.json().then(function (d) {
        showError('formErr', d.error || 'Fehler ' + r.status);
      });
    }).catch(function (err) {
      showError('formErr', 'Netzwerkfehler: ' + err.message);
    });
  };
}
