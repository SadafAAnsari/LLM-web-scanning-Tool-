// Applies the saved theme before first paint. Kept as an external file so the
// nginx Content-Security-Policy can stay strict (`script-src 'self'`).
try {
  var saved = localStorage.getItem("scanner-theme");
  var dark = saved ? saved === "dark" : true;
  document.documentElement.classList.toggle("dark", dark);
} catch (_) {
  /* localStorage can be blocked; the default dark theme still applies. */
}
