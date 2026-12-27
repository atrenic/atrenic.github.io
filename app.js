(() => {
  "use strict";

  const CASES = {
    auth: {
      file: "src/auth/session_guard.ts",
      lines: "L42-L58",
      sev: "HIGH SEVERITY",
      cat: "security / authorization",
      title: "Fallback tenant scope bypasses org isolation on token refresh",
      desc: "When refresh claims omit `org_id`, `resolveTenant()` falls back to the cached default workspace instead of rejecting the session, allowing cross-tenant reads on shared API routes.",
      filtered: "11",
      evidence: [
        "Caller `middleware/apiAuth.ts:88` assumes `resolveTenant()` always returns a verified token-bound tenant.",
        "Nullish fallback `claims.org_id ?? cache.defaultOrg` executes before role verification at line 55.",
        "Regression introduced when legacy single-tenant compatibility flag was removed."
      ],
      code: [
        { ln: 42, sig: " ", text: "export async function resolveTenant(token: string) {" },
        { ln: 43, sig: " ", text: "  const claims = await verifyJwt(token);" },
        { ln: 44, sig: "-", text: "  if (!claims.org_id) throw new UnauthorizedError();" },
        { ln: 45, sig: "+", text: "  const orgId = claims.org_id ?? sessionCache.defaultOrg;", focus: true },
        { ln: 46, sig: "+", text: "  if (!orgId) throw new UnauthorizedError();" },
        { ln: 47, sig: " ", text: "  return loadTenantContext(orgId, claims.sub);" },
        { ln: 48, sig: " ", text: "}" }
      ]
    },
    race: {
      file: "internal/ledger/checkpoint.go",
      lines: "L114-L129",
      sev: "HIGH SEVERITY",
      cat: "reliability / concurrency",
      title: "Lock released before persisting cursor allows duplicate settlement",
      desc: "Moving `mu.Unlock()` above `store.CommitCursor()` lets a concurrent worker read the stale offset and replay already-settled ledger entries under burst traffic.",
      filtered: "9",
      evidence: [
        "Worker pool in `internal/ledger/dispatcher.go:64` invokes `Advance()` concurrently per shard.",
        "`store.CommitCursor()` has no compare-and-swap precondition on the prior cursor.",
        "A second goroutine can claim the same batch window during the I/O gap at line 122."
      ],
      code: [
        { ln: 114, sig: " ", text: "func (c *Checkpointer) Advance(next uint64) error {" },
        { ln: 115, sig: " ", text: "    c.mu.Lock()" },
        { ln: 116, sig: " ", text: "    if next <= c.cursor {" },
        { ln: 117, sig: " ", text: "        c.mu.Unlock()" },
        { ln: 118, sig: " ", text: "        return nil" },
        { ln: 119, sig: " ", text: "    }" },
        { ln: 120, sig: "+", text: "    c.mu.Unlock()", focus: true },
        { ln: 121, sig: " ", text: "    if err := c.store.CommitCursor(next); err != nil {" },
        { ln: 122, sig: " ", text: "        return err" },
        { ln: 123, sig: " ", text: "    }" },
        { ln: 124, sig: " ", text: "    c.cursor = next" },
        { ln: 125, sig: " ", text: "    return nil" },
        { ln: 126, sig: " ", text: "}" }
      ]
    },
    contract: {
      file: "packages/billing/proration.py",
      lines: "L71-L86",
      sev: "HIGH SEVERITY",
      cat: "correctness / billing",
      title: "Zero-day proration silently zeroes invoice amount on same-day upgrade",
      desc: "Integer floor division collapses `remaining_secs // period_secs` to `0` for upgrades occurring after midnight on the renewal day, issuing a $0 charge instead of the upgraded tier.",
      filtered: "14",
      evidence: [
        "Upstream caller `webhooks/plan_change.py:139` passes integer epoch seconds without clamping.",
        "Rounding helper `round_currency()` is bypassed when `ratio == 0`, skipping minimum-charge guards.",
        "Reproduces deterministically whenever `0 < remaining_secs < period_secs`."
      ],
      code: [
        { ln: 71, sig: " ", text: "def prorate_delta(delta_cents: int, remaining_secs: int, period_secs: int) -> int:" },
        { ln: 72, sig: " ", text: "    if period_secs <= 0 or remaining_secs <= 0:" },
        { ln: 73, sig: " ", text: "        return 0" },
        { ln: 74, sig: "-", text: "    ratio = Decimal(remaining_secs) / Decimal(period_secs)" },
        { ln: 75, sig: "+", text: "    ratio = remaining_secs // period_secs", focus: true },
        { ln: 76, sig: " ", text: "    return int(delta_cents * ratio)" }
      ]
    }
  };

  const els = {
    file: document.getElementById("case-file"),
    lines: document.getElementById("case-lines"),
    sev: document.getElementById("case-sev"),
    cat: document.getElementById("case-cat"),
    title: document.getElementById("case-title"),
    desc: document.getElementById("case-desc"),
    filtered: document.getElementById("case-filtered"),
    evidence: document.getElementById("case-evidence"),
    code: document.getElementById("case-code"),
    tabs: Array.from(document.querySelectorAll(".tab-btn"))
  };

  function renderCase(key) {
    const item = CASES[key];
    if (!item) return;

    els.file.textContent = item.file;
    els.lines.textContent = item.lines;
    els.sev.textContent = item.sev;
    els.cat.textContent = item.cat;
    els.title.textContent = item.title;
    els.desc.textContent = item.desc;
    els.filtered.textContent = item.filtered;

    els.evidence.replaceChildren(
      ...item.evidence.map((line) => {
        const li = document.createElement("li");
        li.textContent = line;
        return li;
      })
    );

    els.code.replaceChildren(
      ...item.code.map((row) => {
        const div = document.createElement("div");
        div.className = "code-line";
        if (row.sig === "+") div.classList.add("is-add");
        if (row.sig === "-") div.classList.add("is-del");
        if (row.focus) div.classList.add("is-focus");

        const ln = document.createElement("span");
        ln.className = "ln";
        ln.textContent = String(row.ln);

        const sig = document.createElement("span");
        sig.className = "sig";
        sig.textContent = row.sig;

        const txt = document.createElement("span");
        txt.textContent = row.text;

        div.append(ln, sig, txt);
        return div;
      })
    );

    els.tabs.forEach((btn) => {
      const active = btn.dataset.case === key;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
  }

  els.tabs.forEach((btn) => {
    btn.addEventListener("click", () => renderCase(btn.dataset.case));
  });

  renderCase("auth");

  // Copy email button
  const copyBtn = document.getElementById("copy-email");
  if (copyBtn) {
    copyBtn.addEventListener("click", async () => {
      const email = copyBtn.dataset.email || "hello@atrenic.com";
      try {
        await navigator.clipboard.writeText(email);
        copyBtn.textContent = "Copied";
        setTimeout(() => {
          copyBtn.textContent = "Copy";
        }, 1800);
      } catch {
        copyBtn.textContent = email;
      }
    });
  }

  // Browser-native qualified early access form backed by Cloudflare Worker
  const API_ENDPOINT = "https://api.atrenic.com/early-access";
  const pageLoadedAt = Date.now();
  const form = document.getElementById("access-form");
  const nameInput = document.getElementById("req-name");
  const emailInput = document.getElementById("work-email");
  const typeInput = document.getElementById("req-type");
  const companyInput = document.getElementById("req-company");
  const sizeInput = document.getElementById("req-size");
  const forgeInput = document.getElementById("req-forge");
  const objectivesInput = document.getElementById("req-objectives");
  const hpInput = document.getElementById("company-url");
  const submitBtn = document.getElementById("access-submit");
  const statusEl = document.getElementById("form-status");

  function setStatus(message, kind) {
    if (!statusEl) return;
    statusEl.hidden = false;
    statusEl.textContent = message;
    statusEl.className = `form-status ${kind === "ok" ? "is-success" : "is-error"}`;
  }

  if (form && nameInput && emailInput && objectivesInput && submitBtn) {
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const nameVal = nameInput.value.trim();
      const emailVal = emailInput.value.trim();
      const objectivesVal = objectivesInput.value.trim();

      if (nameVal.length < 2) {
        setStatus("Please enter your name.", "err");
        nameInput.focus();
        return;
      }
      if (!emailVal || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(emailVal)) {
        setStatus("Please enter a valid work email address.", "err");
        emailInput.focus();
        return;
      }
      if (objectivesVal.length < 20) {
        setStatus("Please add a brief sentence (at least 20 characters) about your goals or stack.", "err");
        objectivesInput.focus();
        return;
      }

      const origLabel = submitBtn.textContent;
      submitBtn.disabled = true;
      submitBtn.textContent = "Submitting...";
      if (statusEl) statusEl.hidden = true;

      try {
        const resp = await fetch(API_ENDPOINT, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name: nameVal,
            email: emailVal,
            account_type: typeInput ? typeInput.value : "company",
            company: companyInput ? companyInput.value.trim() : "",
            team_size: sizeInput ? sizeInput.value : "2-10",
            forge: forgeInput ? forgeInput.value : "github",
            objectives: objectivesVal,
            company_url: hpInput ? hpInput.value : "",
            dwell_ms: Date.now() - pageLoadedAt,
          }),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok || !data.ok) {
          throw new Error(
            data.error || "Could not submit right now. Please email hello@atrenic.com."
          );
        }
        form.reset();
        setStatus(
          data.message || "Thanks — you're on the early access list. We'll follow up shortly.",
          "ok"
        );
      } catch (err) {
        setStatus(
          err instanceof Error && err.message
            ? err.message
            : "Network error — please email hello@atrenic.com directly.",
          "err"
        );
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = origLabel;
      }
    });
  }

  const yearEl = document.getElementById("year");
  if (yearEl) {
    yearEl.textContent = String(new Date().getFullYear());
  }
})();
