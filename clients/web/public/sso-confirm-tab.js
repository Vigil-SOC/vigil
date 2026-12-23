// The provider tab tells the original page how this confirmation attempt ended.
// The message is a hint for the dialog; the server still decides the change.
;(function () {
  var el = document.getElementById('vigil-sso-confirm')
  if (!el) return
  var msg = {
    attempt: el.getAttribute('data-attempt') || '',
    outcome: el.getAttribute('data-outcome') || '',
    message: el.getAttribute('data-message') || '',
  }
  try {
    new BroadcastChannel('vigil.sso-confirm').postMessage(msg)
  } catch (e) {}
  try {
    localStorage.setItem('vigil.sso-confirm', JSON.stringify(msg))
  } catch (e) {}
})()
