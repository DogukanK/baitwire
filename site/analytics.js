// Analytics for baitwire.kurnaz.dev, the landing page and the docs.
// Same tools as kurnaz.dev. Page views plus three named clicks (getting started, source, copying a
// code block): no autocapture, no session recording, and the part of the URL after "#" is never sent.
(function () {
  "use strict";
  // Local builds and preview URLs are not visits.
  if (location.hostname !== "baitwire.kurnaz.dev") return;
  var d = document.currentScript.dataset;
  var page = location.origin + location.pathname + location.search;
  var noHash = function (u) { return typeof u === "string" ? u.split("#")[0] : u; };
  var load = function (src, onload) {
    var s = document.createElement("script");
    s.async = true;
    s.src = src;
    if (onload) s.onload = onload;
    document.head.appendChild(s);
  };

  if (d.vercel) {
    window.va = window.va || function () { (window.vaq = window.vaq || []).push(arguments); };
    window.si = window.si || function () { (window.siq = window.siq || []).push(arguments); };
    var strip = function (e) { e.url = noHash(e.url); return e; };
    window.va("beforeSend", strip);
    window.si("beforeSend", strip);
    load("/_vercel/insights/script.js");
    load("/_vercel/speed-insights/script.js");
  }

  if (d.ga) {
    window.dataLayer = window.dataLayer || [];
    window.gtag = function () { window.dataLayer.push(arguments); };
    window.gtag("js", new Date());
    window.gtag("config", d.ga, { page_location: page, page_path: location.pathname });
    load("https://www.googletagmanager.com/gtag/js?id=" + encodeURIComponent(d.ga));
  }

  if (d.phKey && d.phHost) {
    load(d.phHost.replace(".i.posthog.com", "-assets.i.posthog.com") + "/static/array.js", function () {
      if (!window.posthog) return;
      window.posthog.init(d.phKey, {
        api_host: d.phHost,
        person_profiles: "always",
        capture_pageview: false,
        capture_pageleave: false,
        autocapture: false,
        rageclick: false,
        capture_dead_clicks: false,
        capture_heatmaps: false,
        disable_session_recording: true,
        disable_surveys: true,
        mask_all_text: true,
        mask_all_element_attributes: true,
        before_send: function (ev) {
          var p = ev && ev.properties;
          if (p) {
            ["$current_url", "$referrer", "$initial_current_url", "$initial_referrer"].forEach(function (k) {
              if (p[k]) p[k] = noHash(p[k]);
            });
          }
          return ev;
        },
        loaded: function (ph) {
          ph.register({ app: "baitwire" });
          ph.capture("$pageview", { $current_url: page });
        }
      });
    });
  }

  // The clicks that mean "trying it": each tool attaches the visit's source (UTM, referrer) itself.
  var send = function (name) {
    var props = { page_path: location.pathname };
    if (window.va) window.va("event", { name: name, data: props });
    if (window.gtag) window.gtag("event", name, props);
    if (window.posthog && window.posthog.capture) window.posthog.capture(name, props);
  };
  document.addEventListener("click", function (e) {
    if (!e.target.closest) return;
    if (e.target.closest('a[href="/docs/getting-started/"]')) send("getting_started_click");
    else if (e.target.closest('a[href^="https://github.com/DogukanK/baitwire"]')) send("source_click");
    else if (e.target.closest(".expressive-code .copy button")) send("code_copy");
  });
})();
