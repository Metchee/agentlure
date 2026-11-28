// Reports a few facts about the browser that ran this page. Clients that
// never run it (most scrapers and fetch-based agents) are noticed by its
// absence. Nothing identifying is collected.
(function () {
  "use strict";
  var script = document.currentScript;
  var report = {
    visit: (script && script.getAttribute("data-visit")) || "",
    webdriver: navigator.webdriver === true,
    languages: (navigator.languages || []).length,
    plugins: (navigator.plugins || []).length,
    screen_w: (window.screen && screen.width) || 0,
    screen_h: (window.screen && screen.height) || 0,
    touch: "ontouchstart" in window,
    timezone: (window.Intl && Intl.DateTimeFormat().resolvedOptions().timeZone) || ""
  };
  var body = JSON.stringify(report);
  if (navigator.sendBeacon) {
    navigator.sendBeacon("/b", new Blob([body], { type: "application/json" }));
  } else if (window.fetch) {
    fetch("/b", { method: "POST", body: body, headers: { "Content-Type": "application/json" }, keepalive: true });
  }
})();
