(function () {
  if (window.pmysGatewayReady) return;
  window.pmysGatewayReady = true;
  try {
    const parentRoot = window.parent.document.documentElement;
    const updateTheme = () => {
      const dark = parentRoot.classList.contains("dark");
      document.documentElement.classList.toggle("dark", dark);
      document.documentElement.setAttribute("data-bs-theme", dark ? "dark" : "light");
    };
    updateTheme();
    if (window.parent !== window)
      new MutationObserver(updateTheme).observe(parentRoot, {
        attributes: true,
        attributeFilter: ["class"],
      });
  } catch {}

  let scoreOpener;
  document.addEventListener("show.bs.modal", (event) => {
    if (event.target.id === "securityScoreModal") scoreOpener = event.relatedTarget;
  });
  document.addEventListener("hidden.bs.modal", (event) => {
    if (event.target.id !== "securityScoreModal") return;
    const opener = scoreOpener;
    const source = opener?.closest(".modal");
    scoreOpener = null;
    if (!source?.isConnected) return;
    source.addEventListener("shown.bs.modal", () => opener.focus(), { once: true });
    window.bootstrap.Modal.getOrCreateInstance(source).show(opener);
  });

  const originalFetch = window.fetch.bind(window);
  const prefix = window.location.pathname.startsWith("/api/modules/aeks/")
    ? "/api/modules/aeks"
    : "/apps/aeks";
  let session;
  function loadSession() {
    if (session) return session;
    session = originalFetch("/api/auth/me", {
      credentials: "same-origin",
    })
      .then((response) => {
        if (!response.ok) throw new Error("PMYS oturumu doğrulanamadı.");
        return response.json();
      })
      .catch((error) => {
        session = null;
        throw error;
      });
    return session;
  }
  function scoped(input) {
    const url = new URL(input, window.location.href);
    if (
      url.origin === window.location.origin &&
      !url.pathname.startsWith("/apps/") &&
      !url.pathname.startsWith("/ui/") &&
      !url.pathname.startsWith("/api/")
    ) {
      url.pathname = prefix + url.pathname;
    } else if (
      url.origin === window.location.origin &&
      url.pathname.startsWith("/api/") &&
      !url.pathname.startsWith("/api/modules/") &&
      !url.pathname.startsWith("/api/auth/")
    ) {
      url.pathname = prefix + url.pathname;
    }
    return url.href;
  }
  window.fetch = async function (input, options) {
    const request = new Request(
      scoped(input instanceof Request ? input.url : input),
      input instanceof Request ? input : options,
    );
    if (
      request.method !== "GET" &&
      request.method !== "HEAD" &&
      new URL(request.url).origin === window.location.origin
    ) {
      const user = await loadSession();
      request.headers.set("X-PMYS-CSRF", user.csrf);
    }
    const response = await originalFetch(request);
    if (response.status === 403 || response.status === 401) session = null;
    if (response.status === 423 && new URL(request.url).pathname.startsWith(prefix + "/")) {
      window.location.replace(prefix + "/lock/");
    }
    return response;
  };

  async function checkLock() {
    try {
      const response = await originalFetch(prefix + "/lock/status/", { cache: "no-store" });
      if (!response.ok) return;
      const status = await response.json();
      const lockPage = window.location.pathname === prefix + "/lock/";
      if (status.is_locked && !lockPage) window.location.replace(prefix + "/lock/");
      if (lockPage && Boolean(document.getElementById("unlockBtn")) !== status.is_locked)
        window.location.reload();
    } catch {}
  }
  window.addEventListener("storage", (event) => {
    if (event.key === "pmys-aeks-lock") checkLock();
  });
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") checkLock();
  });

  function setFormBusy(form, busy) {
    form.setAttribute("aria-busy", String(busy));
    form.querySelector('[type="submit"]').disabled = busy;
  }

  document.addEventListener("submit", async (event) => {
    if (event.defaultPrevented) return;
    const form = event.target;
    if (
      !form.matches('form[data-pmys-form][method="post" i]') ||
      !window.location.pathname.startsWith(prefix + "/")
    )
      return;
    event.preventDefault();
    if (form.getAttribute("aria-busy") === "true") return;

    const notice = form.querySelector("[data-form-error]");
    notice.hidden = true;
    setFormBusy(form, true);
    const fallback = "İşlem sonucu alınamadı. Sayfayı yenileyip kaydı kontrol edin.";
    try {
      const response = await window.fetch(form.action, {
        method: "POST",
        headers: { Accept: "application/json" },
        body: new URLSearchParams(new FormData(form)),
        mode: "same-origin",
        credentials: "same-origin",
        redirect: "error",
      });
      const result = await response.json().catch(() => null);
      if (!response.ok) throw new Error(result?.error || result?.detail || fallback);
      if (typeof result?.redirect !== "string") throw new Error(fallback);
      const target = new URL(result.redirect, form.action);
      const expected = new URL(form.dataset.successPath || form.action, form.action);
      if (target.origin !== window.location.origin || target.pathname !== expected.pathname) {
        throw new Error(fallback);
      }
      window.location.assign(target.href);
    } catch (error) {
      notice.textContent = error instanceof TypeError ? fallback : error.message;
      notice.hidden = false;
      setFormBusy(form, false);
    }
  });

  window.addEventListener("pageshow", (event) => {
    if (event.persisted) {
      session = null;
      checkLock();
      document
        .querySelectorAll('form[data-pmys-form][aria-busy="true"]')
        .forEach((form) => setFormBusy(form, false));
    }
  });

  const originalOpen = XMLHttpRequest.prototype.open;
  const originalSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function (method, url, ...rest) {
    this.pmysMethod = method.toUpperCase();
    this.pmysUrl = scoped(url);
    return originalOpen.call(this, method, this.pmysUrl, ...rest);
  };
  XMLHttpRequest.prototype.send = function (body) {
    if (this.pmysMethod === "GET" || this.pmysMethod === "HEAD")
      return originalSend.call(this, body);
    loadSession()
      .then((user) => {
        if (new URL(this.pmysUrl).origin === window.location.origin)
          this.setRequestHeader("X-PMYS-CSRF", user.csrf);
        originalSend.call(this, body);
      })
      .catch(() => this.dispatchEvent(new Event("error")));
  };
})();
