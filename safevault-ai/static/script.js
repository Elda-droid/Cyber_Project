/**
 * SafeVault AI — client-side UX: mobile nav, clipboard copy, show/hide secrets,
 * vault table search + category filter.
 */
(function () {
  "use strict";

  function $(sel, root) {
    return (root || document).querySelector(sel);
  }
  function $all(sel, root) {
    return Array.prototype.slice.call((root || document).querySelectorAll(sel));
  }

  /* --- Mobile sidebar --- */
  var toggle = $("#menuToggle");
  var sidebar = $("#sidebar");
  var backdrop = $("#sidebarBackdrop");
  if (toggle && sidebar && backdrop) {
    function openNav() {
      document.body.classList.add("nav-open");
      backdrop.hidden = false;
      toggle.setAttribute("aria-expanded", "true");
    }
    function closeNav() {
      document.body.classList.remove("nav-open");
      backdrop.hidden = true;
      toggle.setAttribute("aria-expanded", "false");
    }
    toggle.addEventListener("click", function () {
      if (document.body.classList.contains("nav-open")) closeNav();
      else openNav();
    });
    backdrop.addEventListener("click", closeNav);
    $all(".sidebar .nav-link").forEach(function (link) {
      link.addEventListener("click", function () {
        if (window.matchMedia("(max-width: 860px)").matches) closeNav();
      });
    });
    window.addEventListener("resize", function () {
      if (!window.matchMedia("(max-width: 860px)").matches) {
        closeNav();
      }
    });
  }

  /* --- Copy to clipboard --- */
  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
    } finally {
      document.body.removeChild(ta);
    }
    return Promise.resolve();
  }

  $all(".js-copy").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var targetSel = btn.getAttribute("data-copy-target");
      var text = null;
      if (targetSel) {
        var el = document.querySelector(targetSel);
        if (el) text = el.value != null ? el.value : el.textContent;
      }
      if (!text) return;
      copyText(text.trim())
        .then(function () {
          var prev = btn.textContent;
          btn.textContent = "Copied";
          btn.disabled = true;
          window.setTimeout(function () {
            btn.textContent = prev;
            btn.disabled = false;
          }, 1200);
        })
        .catch(function () {
          window.alert("Copy failed — select the text manually.");
        });
    });
  });

  /* --- Show / hide password fields --- */
  $all(".js-toggle-vis").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var sel = btn.getAttribute("data-target");
      if (!sel) return;
      var input = document.querySelector(sel);
      if (!input || input.tagName !== "INPUT") return;
      var isPwd = input.getAttribute("type") === "password";
      input.setAttribute("type", isPwd ? "text" : "password");
      btn.textContent = isPwd ? "Hide" : "Show";
    });
  });

  /* --- Vault search + category --- */
  var search = $("#vaultSearch");
  var catFilter = $("#categoryFilter");
  var table = $("#vaultTable");

  function applyVaultFilters() {
    if (!table) return;
    var q = (search && search.value ? search.value : "").toLowerCase().trim();
    var cat = catFilter && catFilter.value ? catFilter.value.toLowerCase() : "";
    $all("tbody tr", table).forEach(function (row) {
      var hay = (row.getAttribute("data-search") || "").toLowerCase();
      var rowCat = (row.getAttribute("data-category") || "").toLowerCase();
      var okQ = !q || hay.indexOf(q) !== -1;
      var okC = !cat || rowCat === cat;
      row.style.display = okQ && okC ? "" : "none";
    });
  }

  if (search) search.addEventListener("input", applyVaultFilters);
  if (catFilter) catFilter.addEventListener("change", applyVaultFilters);
})();
