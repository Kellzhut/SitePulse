/* SitePulse Frontend Controller — zero dependencies, safe DOM rendering, native <dialog> */

(() => {
  "use strict";

  const state = {
    account: null,
    plans: null,
    billing: { mode: "demo" },
    database: { engine: "sqlite", persistent: false },
    mailer: { configured: false, provider: "none", has_admin_reset_key: false },
    samples: [],
    audits: [],
    leads: [],
    currentAudit: null,
    compareAudit: null,
    activeMode: "url",
    activeFilter: "all",
    billingCycle: "monthly",
    pendingPlan: "pro",
    authMode: "register",
  };

  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function scoreColor(score) {
    if (score >= 85) return "var(--success)";
    if (score >= 65) return "var(--warning)";
    return "var(--danger)";
  }

  function gradeTone(score) {
    if (score >= 85) return "good";
    if (score >= 65) return "warn";
    return "bad";
  }

  function formatCurrency(amount) {
    return new Intl.NumberFormat("en-US", {
      style: "currency",
      currency: "USD",
      maximumFractionDigits: 0,
    }).format(Math.max(0, Math.round(amount)));
  }

  function showBanner(message, tone = "info") {
    const el = $("status-banner");
    el.textContent = message;
    el.className = `status-banner ${tone}`;
    el.classList.remove("hidden");
  }

  function hideBanner() {
    $("status-banner").classList.add("hidden");
  }

  async function api(path, options = {}) {
    const res = await fetch(path, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `Request failed (${res.status})`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  /* ---------------- Theme ---------------- */
  function initTheme() {
    const saved = localStorage.getItem("sp_theme");
    const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    const theme = saved || (prefersDark ? "dark" : "light");
    applyTheme(theme);

    $("theme-toggle").addEventListener("click", () => {
      const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
      localStorage.setItem("sp_theme", next);
      applyTheme(next);
    });
  }

  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    $("theme-icon").textContent = theme === "dark" ? "☀" : "☾";
    $("theme-toggle").setAttribute("aria-pressed", String(theme === "dark"));
  }

  /* ---------------- Gauge SVG ---------------- */
  function renderGaugeHtml(score, large = false) {
    const r = 28;
    const circ = 2 * Math.PI * r;
    const clamped = Math.max(0, Math.min(100, Number(score) || 0));
    const offset = circ * (1 - clamped / 100);
    const color = scoreColor(clamped);
    return `
      <div class="gauge ${large ? "gauge-lg" : ""}" aria-label="Score ${clamped} out of 100">
        <svg viewBox="0 0 68 68" aria-hidden="true">
          <circle class="gauge-bg" cx="34" cy="34" r="${r}"></circle>
          <circle class="gauge-fg" cx="34" cy="34" r="${r}"
            stroke="${color}"
            stroke-dasharray="${circ.toFixed(1)}"
            stroke-dashoffset="${offset.toFixed(1)}"></circle>
        </svg>
        <span class="gauge-label">${clamped}</span>
      </div>
    `;
  }

  /* ---------------- Account & Header Sync ---------------- */
  function renderAccountUI() {
    const acct = state.account;
    if (!acct) return;

    const planName = acct.limits?.name || "Starter";
    $("plan-badge-label").textContent = planName;
    const unlimited = acct.limits?.monthly_audits >= 999999;
    $("usage-chip").textContent = unlimited
      ? "Unlimited"
      : `${acct.audits_this_month}/${acct.limits.monthly_audits}`;

    const modePill = $("billing-mode-pill");
    if (state.billing?.mode === "stripe_live") {
      modePill.textContent = state.billing?.key_env === "test" ? "Stripe Sandbox" : "Stripe Live";
      modePill.classList.add("live");
    } else {
      modePill.textContent = "Demo Billing";
      modePill.classList.remove("live");
    }

    // White-label header/report brand if Agency plan
    const customAgency = acct.plan === "agency" && acct.agency_name;
    $("header-brand-name").textContent = customAgency ? acct.agency_name : "SitePulse";
    $("report-brand-eyebrow").textContent = customAgency
      ? `${acct.agency_name}${acct.agency_tagline ? " — " + acct.agency_tagline : ""}`
      : "SitePulse Audit Report";

    // Upgrade button visibility
    $("header-upgrade-btn").classList.toggle("hidden", acct.plan === "agency");
    $("header-upgrade-btn").textContent = acct.plan === "pro" ? "Go Agency" : "Upgrade";

    $("audit-quota-note").textContent = unlimited
      ? `${planName} plan active — unlimited audits & full copy-paste fix code unlocked.`
      : `Starter plan: ${acct.audits_this_month} of ${acct.limits.monthly_audits} free audits used this month.`;

    // Pricing buttons
    $("plan-btn-free").textContent = acct.plan === "free" ? "Current Plan" : "Starter Tier";
    $("plan-btn-pro").textContent = acct.plan === "pro" ? "Current Plan (Pro)" : "Upgrade to Pro";
    $("plan-btn-pro").disabled = acct.plan === "pro";
    $("plan-btn-agency").textContent = acct.plan === "agency" ? "Current Plan (Agency)" : "Upgrade to Agency";
    $("plan-btn-agency").disabled = acct.plan === "agency";

    // Account modal fields
    $("account-plan-summary").textContent = `Current tier: ${planName} (${acct.billing_cycle}). ${
      acct.email ? "Email: " + acct.email : "No email saved yet."
    }`;
    $("acct-email").value = acct.email || "";
    $("acct-agency-name").value = acct.agency_name || "";
    $("acct-agency-tagline").value = acct.agency_tagline || "";

    const isAgency = acct.plan === "agency";
    $("acct-agency-name").disabled = !isAgency;
    $("acct-agency-tagline").disabled = !isAgency;

    // Auth button & sign out visibility
    const signedIn = Boolean(acct.has_password);
    $("open-auth-btn").textContent = signedIn ? "Switch Account" : "Sign In";
    $("open-auth-btn").classList.toggle("hidden", signedIn);
    $("account-logout-btn").classList.toggle("hidden", !signedIn);

    $("account-downgrade-btn").classList.toggle(
      "hidden",
      !(acct.plan !== "free" && state.billing?.mode === "demo")
    );
    $("account-portal-btn").classList.toggle(
      "hidden",
      !(state.billing?.mode === "stripe_live" && acct.has_stripe_customer)
    );

    renderStripeChecklist();
    renderLeadsList();
  }

  function renderStripeChecklist() {
    const b = state.billing || {};
    const db = state.database || {};
    const m = state.mailer || {};
    const dbLabel =
      db.engine === "postgres"
        ? "PostgreSQL (Persistent)"
        : db.persistent
        ? "SQLite (Persistent Disk)"
        : "SQLite (Local / Ephemeral)";
    const mailLabel = m.configured
      ? `Active (${m.provider.toUpperCase()})`
      : m.has_admin_reset_key
      ? "Recovery Key Active"
      : "Not set (Optional)";
    const items = [
      ["DATABASE_URL", db.engine === "postgres" || db.persistent, dbLabel],
      ["PASSWORD_RESET_MAIL", m.configured || m.has_admin_reset_key, mailLabel],
      ["STRIPE_SECRET_KEY", b.has_secret_key, b.has_secret_key ? "Configured" : "Not set (Demo)"],
      ["STRIPE_WEBHOOK_SECRET", b.has_webhook_secret, b.has_webhook_secret ? "Configured" : "Not set (Demo)"],
      ["STRIPE_PRICE_ID_PRO_MONTHLY", b.has_pro_price, b.has_pro_price ? "Configured" : "Not set (Demo)"],
      ["STRIPE_PRICE_ID_AGENCY_MONTHLY", b.has_agency_price, b.has_agency_price ? "Configured" : "Not set (Demo)"],
    ];
    $("stripe-checklist").innerHTML = items
      .map(
        ([k, ok, label]) =>
          `<li><code>${escapeHtml(k)}</code><span style="color:${
            ok ? "var(--success)" : "var(--ink-muted)"
          };font-weight:700">${escapeHtml(label)}</span></li>`
      )
      .join("");
  }

  function renderLeadsList() {
    const leads = state.leads || [];
    $("leads-count-badge").textContent = String(leads.length);
    if (!leads.length) {
      $("leads-list").innerHTML = `<p class="muted">No leads captured yet. Submit an email inside any audit's Revenue Impact widget to test lead capture.</p>`;
      return;
    }
    $("leads-list").innerHTML = leads
      .map(
        (l) => `
        <div class="lead-item">
          <strong>${escapeHtml(l.email)}</strong>
          <div class="muted">${escapeHtml(l.audited_target)} &bull; Score ${Number(l.overall_score)}/100 &bull; Est. leak ${formatCurrency(l.est_monthly_loss)}/mo</div>
        </div>`
      )
      .join("");
  }

  /* ---------------- Audit Rendering ---------------- */
  function renderAudit(audit) {
    state.currentAudit = audit;
    $("results-section").classList.remove("hidden");

    const overall = Number(audit.overall_score) || 0;
    $("results-heading").textContent = audit.target_label;
    $("report-target-meta").textContent = `${audit.target_url || "Direct HTML inspection"} • ${
      audit.total_issues
    } actionable findings detected`;

    $("overall-gauge").innerHTML = renderGaugeHtml(overall, true);
    const gradeEl = $("overall-grade");
    gradeEl.textContent = `Grade ${audit.grade}`;
    gradeEl.className = `grade-pill ${gradeTone(overall)}`;

    $("overall-verdict").textContent =
      overall >= 88
        ? "Strong technical foundation with minor optimization opportunities."
        : overall >= 68
        ? "Noticeable conversion and Core Web Vitals drag — quick fixes available."
        : "Critical speed, SEO, or accessibility issues actively leaking traffic and revenue.";

    const m = audit.metrics || {};
    $("quick-metrics").innerHTML = `
      <div><dt>HTML Size</dt><dd>${escapeHtml(m.html_kb ?? 0)} KB</dd></div>
      <div><dt>TTFB</dt><dd>${m.ttfb_ms != null ? escapeHtml(m.ttfb_ms) + " ms" : "N/A"}</dd></div>
      <div><dt>Blocking JS</dt><dd>${escapeHtml(m.blocking_scripts ?? 0)}</dd></div>
      <div><dt>Images</dt><dd>${escapeHtml(m.image_count ?? 0)}</dd></div>
    `;

    const cats = [
      ["performance", "Performance & CWV", "LCP, CLS & render-blocking assets"],
      ["seo", "SEO & Conversion", "SERP metadata, headings & social cards"],
      ["accessibility", "Accessibility", "WCAG labels, semantics & keyboard flow"],
      ["security", "Security & Trust", "HTTPS, CSP, HSTS & mixed content"],
    ];
    $("category-cards").innerHTML = cats
      .map(([key, title, desc]) => {
        const val = audit.scores?.[key] ?? 0;
        return `
          <article class="cat-card">
            ${renderGaugeHtml(val, false)}
            <div>
              <h3>${escapeHtml(title)}</h3>
              <p>${escapeHtml(desc)}</p>
            </div>
          </article>
        `;
      })
      .join("");

    updateRevenueCalculator();
    renderIssues();
    renderPaywallBanner();

    $("results-section").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function calculateMonthlyLoss() {
    const audit = state.currentAudit;
    if (!audit) return 0;
    const visitors = Math.max(0, Number($("roi-visitors").value) || 0);
    const cvr = Math.max(0, Number($("roi-cvr").value) || 0) / 100;
    const aov = Math.max(0, Number($("roi-aov").value) || 0);
    const currentRevenue = visitors * cvr * aov;
    // Conservative uplift model: each 10 points below 95 correlates with ~2.2% conversion/organic leakage (capped at 22%)
    const gap = Math.max(0, 95 - Number(audit.overall_score || 0));
    const leakageRate = Math.min(0.22, (gap / 10) * 0.022);
    return Math.round(currentRevenue * leakageRate);
  }

  function updateRevenueCalculator() {
    const monthly = calculateMonthlyLoss();
    const annual = monthly * 12;
    const proCost = 29;
    const multiple = monthly > 0 ? Math.max(1, Math.round(monthly / proCost)) : 0;
    $("roi-monthly-loss").textContent = `${formatCurrency(monthly)} / mo`;
    $("roi-annual-loss").textContent = `${formatCurrency(annual)} / yr`;
    $("roi-multiple").textContent = multiple > 0 ? `${multiple}x ROI` : "Already Optimized";
  }

  function renderIssues() {
    const audit = state.currentAudit;
    if (!audit) return;

    const issues = audit.issues || [];
    const filtered = issues.filter((issue) => {
      if (state.activeFilter === "all") return true;
      if (state.activeFilter === "critical") return issue.severity === "critical";
      return issue.category === state.activeFilter;
    });

    const criticalCount = issues.filter((i) => i.severity === "critical").length;
    $("findings-summary").textContent = `Showing ${filtered.length} of ${issues.length} findings (${criticalCount} critical).`;

    if (!filtered.length) {
      $("issues-list").innerHTML = `<div class="card"><p class="muted">No issues match this filter — great job!</p></div>`;
      return;
    }

    $("issues-list").innerHTML = filtered
      .map((issue) => {
        const sevClass = `sev-${escapeHtml(issue.severity)}`;
        const badgeClass = `badge-${escapeHtml(issue.severity)}`;
        const cwvBadge = issue.cwv_metric
          ? `<span class="badge badge-cat">${escapeHtml(issue.cwv_metric)}</span>`
          : "";

        let bottomHtml = "";
        if (issue.locked) {
          bottomHtml = `
            <div class="locked-box">
              <span><strong>Pro Feature:</strong> Unlock full root-cause analysis &amp; copy-paste remediation code.</span>
              <button type="button" class="btn btn-primary" data-upgrade-plan="pro">Unlock with Pro</button>
            </div>
          `;
        } else if (issue.fix_locked) {
          bottomHtml = `
            <p class="issue-rec"><strong>Recommended fix:</strong> ${escapeHtml(issue.recommendation)}</p>
            <div class="locked-box">
              <span><strong>Copy-paste fix snippet locked</strong> on Starter plan.</span>
              <button type="button" class="btn btn-secondary" data-upgrade-plan="pro">Unlock Code Fixes</button>
            </div>
          `;
        } else {
          bottomHtml = `
            <p class="issue-rec"><strong>Recommended fix:</strong> ${escapeHtml(issue.recommendation)}</p>
            <div class="snippet-box">
              <div class="snippet-bar">
                <span>Copy-paste remediation</span>
                <button type="button" class="btn btn-ghost" style="min-height:32px;padding:0.2rem 0.65rem;font-size:0.8rem" data-copy-snippet="${escapeHtml(issue.id)}">Copy Code</button>
              </div>
              <pre><code>${escapeHtml(issue.fix_snippet)}</code></pre>
            </div>
          `;
        }

        return `
          <article class="issue-card ${sevClass}">
            <div class="issue-top">
              <div>
                <div class="issue-badges">
                  <span class="badge ${badgeClass}">${escapeHtml(issue.severity)}</span>
                  <span class="badge badge-cat">${escapeHtml(issue.category)}</span>
                  ${cwvBadge}
                </div>
                <h3>${escapeHtml(issue.title)}</h3>
              </div>
              <span class="muted" style="font-weight:700;font-size:0.84rem">-${Number(issue.points_deducted)} pts</span>
            </div>
            <p class="issue-impact">${escapeHtml(issue.impact)}</p>
            ${bottomHtml}
          </article>
        `;
      })
      .join("");
  }

  function renderPaywallBanner() {
    const audit = state.currentAudit;
    const banner = $("paywall-banner");
    if (!audit || audit.fixes_unlocked) {
      banner.classList.add("hidden");
      return;
    }
    const locked = Number(audit.locked_issues_count || 0);
    $("paywall-title").textContent =
      locked > 0
        ? `Unlock ${locked} hidden issue${locked === 1 ? "" : "s"} + copy-paste fixes for ${audit.target_label}`
        : `Unlock copy-paste code fixes & client PDF exports`;
    banner.classList.remove("hidden");
  }

  /* ---------------- Audit History & Compare ---------------- */
  function renderHistory() {
    const tbody = $("history-tbody");
    const audits = state.audits || [];
    if (!audits.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">No audits yet. Run your first audit above to see scores and revenue impact.</td></tr>`;
      return;
    }
    tbody.innerHTML = audits
      .map(
        (a) => `
        <tr>
          <td><strong>${escapeHtml(a.target_label)}</strong></td>
          <td><span class="grade-pill ${gradeTone(a.overall_score)}">${escapeHtml(a.grade)} (${a.overall_score})</span></td>
          <td>${a.scores.performance}</td>
          <td>${a.scores.seo}</td>
          <td>${a.scores.accessibility}</td>
          <td>${a.scores.security}</td>
          <td>${a.issue_count} (${a.critical_count} crit)</td>
          <td><button type="button" class="btn btn-secondary" style="min-height:36px;padding:0.25rem 0.75rem" data-load-audit="${escapeHtml(a.id)}">Open</button></td>
        </tr>
      `
      )
      .join("");
  }

  function openComparePanel() {
    if (!state.account?.limits?.competitor_compare) {
      openCheckoutDialog("pro");
      showBanner("Side-by-side competitor comparison is a Pro feature. Upgrade to unlock it.", "info");
      return;
    }
    const others = (state.audits || []).filter((a) => a.id !== state.currentAudit?.id);
    if (!others.length) {
      showBanner("Run at least one more audit (e.g., another sample site) to compare side-by-side.", "info");
      return;
    }
    const select = $("compare-select");
    select.innerHTML = others
      .map((a) => `<option value="${escapeHtml(a.id)}">${escapeHtml(a.target_label)} (${a.overall_score})</option>`)
      .join("");
    $("compare-panel").classList.remove("hidden");
    renderComparison(others[0]);
  }

  function renderComparison(other) {
    const cur = state.currentAudit;
    if (!cur || !other) return;
    const rows = [
      ["Overall Score", cur.overall_score, other.overall_score],
      ["Performance", cur.scores.performance, other.scores.performance],
      ["SEO", cur.scores.seo, other.scores.seo],
      ["Accessibility", cur.scores.accessibility, other.scores.accessibility],
      ["Security", cur.scores.security, other.scores.security],
    ];
    $("compare-table-wrap").innerHTML = `
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">Metric</th>
              <th scope="col">${escapeHtml(cur.target_label)}</th>
              <th scope="col">${escapeHtml(other.target_label)}</th>
              <th scope="col">Difference</th>
            </tr>
          </thead>
          <tbody>
            ${rows
              .map(([label, a, b]) => {
                const diff = a - b;
                const cls = diff > 0 ? "delta-pos" : diff < 0 ? "delta-neg" : "";
                const sign = diff > 0 ? `+${diff}` : String(diff);
                return `<tr><td><strong>${label}</strong></td><td>${a}</td><td>${b}</td><td class="${cls}">${sign} pts</td></tr>`;
              })
              .join("")}
          </tbody>
        </table>
      </div>
    `;
  }

  /* ---------------- Pricing & Checkout Modal ---------------- */
  function updatePricingDisplay() {
    const annual = state.billingCycle === "annual";
    $("price-pro").textContent = annual ? "$23" : "$29";
    $("price-agency").textContent = annual ? "$63" : "$79";
    $("cycle-monthly-btn").classList.toggle("active", !annual);
    $("cycle-annual-btn").classList.toggle("active", annual);
  }

  function openCheckoutDialog(plan) {
    state.pendingPlan = plan === "agency" ? "agency" : "pro";
    const info = state.plans?.[state.pendingPlan];
    const annual = state.billingCycle === "annual";
    const monthlyRate = annual ? info.annual_price : info.monthly_price;
    const billedToday = annual ? monthlyRate * 12 : monthlyRate;
    const isDemo = state.billing?.mode !== "stripe_live";

    $("checkout-mode-label").textContent = isDemo ? "Demo Checkout (Stripe-Ready)" : "Secure Stripe Checkout";
    $("checkout-title").textContent = `Upgrade to SitePulse ${info.name}`;
    $("checkout-summary").innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:baseline;gap:1rem">
        <div>
          <strong>SitePulse ${escapeHtml(info.name)}</strong>
          <div class="muted">${annual ? "Annual subscription (Save 20%)" : "Monthly recurring subscription"}</div>
        </div>
        <div style="text-align:right">
          <strong style="font-size:1.35rem">$${billedToday}</strong>
          <div class="muted">${annual ? `$${monthlyRate}/mo billed yearly` : "per month"}</div>
        </div>
      </div>
    `;

    $("checkout-email").value = state.account?.email || "";
    $("checkout-demo-note").classList.toggle("hidden", !isDemo);
    $("checkout-submit-btn").textContent = isDemo
      ? `Activate ${info.name} in Demo Mode`
      : `Continue to Stripe Checkout ($${billedToday})`;
    $("checkout-error").classList.add("hidden");
    $("checkout-dialog").showModal();
  }

  async function handleCheckoutSubmit(e) {
    e.preventDefault();
    const email = $("checkout-email").value.trim();
    const errEl = $("checkout-error");
    errEl.classList.add("hidden");

    if (!email || !email.includes("@")) {
      errEl.textContent = "Please enter a valid billing email address.";
      errEl.classList.remove("hidden");
      return;
    }

    const submitBtn = $("checkout-submit-btn");
    submitBtn.disabled = true;
    try {
      const session = await api("/api/checkout/create-session", {
        method: "POST",
        body: JSON.stringify({
          plan: state.pendingPlan,
          billing_cycle: state.billingCycle,
          email,
        }),
      });

      if (session.mode === "stripe_live" && session.checkout_url) {
        window.location.href = session.checkout_url;
        return;
      }

      // Demo Checkout completion
      const completed = await api("/api/checkout/demo-complete", {
        method: "POST",
        body: JSON.stringify({
          plan: state.pendingPlan,
          billing_cycle: state.billingCycle,
          email,
        }),
      });
      state.account = completed.account;
      renderAccountUI();
      $("checkout-dialog").close();

      // Immediately unlock the currently displayed audit!
      if (state.currentAudit?.id) {
        const refreshed = await api(`/api/audits/${encodeURIComponent(state.currentAudit.id)}`);
        renderAudit(refreshed.audit);
      }

      showBanner(
        `Welcome to SitePulse ${state.account.limits.name}! All issues, fix snippets, and exports are now unlocked.`,
        "success"
      );
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    } finally {
      submitBtn.disabled = false;
    }
  }

  /* ---------------- Dialog Light Dismiss ---------------- */
  function setupDialog(id) {
    const dialog = $(id);
    dialog.addEventListener("click", (e) => {
      if (e.target === dialog) dialog.close();
    });
  }

  /* ---------------- Event Wiring ---------------- */
  function bindEvents() {
    // Tabs
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const mode = btn.dataset.mode;
        state.activeMode = mode;
        document.querySelectorAll(".tab-btn").forEach((b) => {
          const active = b.dataset.mode === mode;
          b.classList.toggle("active", active);
          b.setAttribute("aria-selected", String(active));
        });
        ["sample", "url", "html"].forEach((m) => {
          $(`panel-${m}`).classList.toggle("hidden", m !== mode);
        });
        $("audit-error").classList.add("hidden");
      });
    });

    // Audit Submit
    $("audit-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      hideBanner();
      const errEl = $("audit-error");
      errEl.classList.add("hidden");

      const payload = { mode: state.activeMode };
      if (state.activeMode === "sample") {
        payload.sample_id = $("sample-select").value;
      } else if (state.activeMode === "url") {
        payload.url = $("url-input").value.trim();
      } else {
        payload.label = $("html-label-input").value.trim();
        payload.html = $("html-textarea").value;
      }

      const btn = $("run-audit-btn");
      const prevLabel = btn.textContent;
      btn.disabled = true;
      btn.textContent = "Scanning & Scoring...";

      try {
        const data = await api("/api/audit", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        state.account = data.account;
        state.audits = data.audits;
        renderAccountUI();
        renderHistory();
        renderAudit(data.audit);
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
        if (err.data?.upgrade_required) {
          openCheckoutDialog("pro");
        }
      } finally {
        btn.disabled = false;
        btn.textContent = prevLabel;
      }
    });

    // ROI inputs
    ["roi-visitors", "roi-cvr", "roi-aov"].forEach((id) => {
      $(id).addEventListener("input", updateRevenueCalculator);
    });

    // Lead Capture
    $("lead-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const email = $("lead-email").value.trim();
      const fb = $("lead-feedback");
      if (!email || !email.includes("@")) {
        fb.textContent = "Please enter a valid email address.";
        return;
      }
      try {
        const res = await api("/api/leads", {
          method: "POST",
          body: JSON.stringify({
            email,
            audited_target: state.currentAudit?.target_label || "Website Audit",
            overall_score: state.currentAudit?.overall_score || 0,
            est_monthly_loss: calculateMonthlyLoss(),
          }),
        });
        state.leads = res.leads;
        renderLeadsList();
        $("lead-email").value = "";
        fb.textContent = "Lead saved to your Workspace Lead Inbox!";
      } catch (err) {
        fb.textContent = err.message;
      }
    });

    // Filter pills
    document.querySelectorAll(".filter-pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        state.activeFilter = pill.dataset.filter;
        document.querySelectorAll(".filter-pill").forEach((p) => {
          p.classList.toggle("active", p === pill);
        });
        renderIssues();
      });
    });

    // Delegate dynamic clicks (upgrade buttons, copy code, load history audit)
    document.addEventListener("click", async (e) => {
      const upgradeEl = e.target.closest("[data-upgrade-plan]");
      if (upgradeEl) {
        if ($("account-dialog").open) $("account-dialog").close();
        openCheckoutDialog(upgradeEl.dataset.upgradePlan);
        return;
      }

      const closeEl = e.target.closest("[data-close-dialog]");
      if (closeEl) {
        $(closeEl.dataset.closeDialog)?.close();
        return;
      }

      const copyEl = e.target.closest("[data-copy-snippet]");
      if (copyEl && state.currentAudit) {
        const issue = state.currentAudit.issues.find((i) => i.id === copyEl.dataset.copySnippet);
        if (issue?.fix_snippet) {
          try {
            await navigator.clipboard.writeText(issue.fix_snippet);
            copyEl.textContent = "Copied!";
            setTimeout(() => {
              copyEl.textContent = "Copy Code";
            }, 1500);
          } catch {
            showBanner("Copy failed — select and copy the code snippet manually.", "error");
          }
        }
        return;
      }

      const loadEl = e.target.closest("[data-load-audit]");
      if (loadEl) {
        try {
          const res = await api(`/api/audits/${encodeURIComponent(loadEl.dataset.loadAudit)}`);
          state.account = res.account;
          renderAccountUI();
          renderAudit(res.audit);
        } catch (err) {
          showBanner(err.message, "error");
        }
      }
    });

    // Compare controls
    $("compare-btn").addEventListener("click", openComparePanel);
    $("close-compare-btn").addEventListener("click", () => $("compare-panel").classList.add("hidden"));
    $("compare-select").addEventListener("change", (e) => {
      const found = state.audits.find((a) => a.id === e.target.value);
      if (found) renderComparison(found);
    });

    // Exports
    $("export-json-btn").addEventListener("click", () => {
      if (!state.account?.limits?.export_reports) {
        openCheckoutDialog("pro");
        return;
      }
      if (!state.currentAudit) return;
      const blob = new Blob([JSON.stringify(state.currentAudit, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `sitepulse-audit-${state.currentAudit.id || "report"}.json`;
      a.click();
      URL.revokeObjectURL(url);
    });

    $("export-print-btn").addEventListener("click", () => {
      if (!state.account?.limits?.export_reports) {
        openCheckoutDialog("pro");
        return;
      }
      window.print();
    });

    // Billing cycle toggle
    document.querySelectorAll(".toggle-opt").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.billingCycle = btn.dataset.cycle;
        updatePricingDisplay();
      });
    });

    // Header actions
    $("header-upgrade-btn").addEventListener("click", () => {
      openCheckoutDialog(state.account?.plan === "pro" ? "agency" : "pro");
    });
    $("open-auth-btn").addEventListener("click", () => {
      $("auth-email").value = state.account?.email || "";
      $("auth-password").value = "";
      $("auth-error").classList.add("hidden");
      $("auth-dialog").showModal();
    });
    $("open-account-btn").addEventListener("click", () => {
      renderAccountUI();
      $("account-feedback").textContent = "";
      $("account-dialog").showModal();
    });

    // Auth modal tabs & form
    document.querySelectorAll("[data-auth-mode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.authMode = btn.dataset.authMode;
        const isRegister = state.authMode === "register";
        document.querySelectorAll("[data-auth-mode]").forEach((b) => {
          const active = b.dataset.authMode === state.authMode;
          b.classList.toggle("active", active);
          b.setAttribute("aria-selected", String(active));
        });
        $("auth-helper-text").textContent = isRegister
          ? "Save a password to keep your audits and Pro/Agency subscription accessible from any browser or device."
          : "Sign in with your email and password to restore your saved audits and Pro/Agency plan.";
        $("auth-submit-btn").textContent = isRegister ? "Create Account" : "Sign In";
        $("auth-password").setAttribute("autocomplete", isRegister ? "new-password" : "current-password");
        $("forgot-link-row").classList.toggle("hidden", isRegister);
        $("auth-error").classList.add("hidden");
      });
    });

    function showResetMode(mode) {
      $("reset-mode-tabs").classList.toggle("hidden", mode === "token");
      $("forgot-email-form").classList.toggle("hidden", mode !== "email");
      $("admin-reset-form").classList.toggle("hidden", mode !== "recovery");
      $("redeem-reset-form").classList.toggle("hidden", mode !== "token");
      document.querySelectorAll("[data-reset-mode]").forEach((b) => {
        const active = b.dataset.resetMode === mode;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", String(active));
      });
      $("forgot-email-error").classList.add("hidden");
      $("forgot-email-success").classList.add("hidden");
      $("admin-reset-error").classList.add("hidden");
      $("redeem-reset-error").classList.add("hidden");
    }

    $("open-forgot-btn").addEventListener("click", () => {
      const prefill = $("auth-email").value.trim() || state.account?.email || "";
      $("auth-dialog").close();
      $("forgot-email-input").value = prefill;
      $("admin-reset-email").value = prefill;
      $("admin-reset-key").value = "";
      $("admin-reset-password").value = "";
      const defaultMode = !state.mailer?.configured && state.mailer?.has_admin_reset_key ? "recovery" : "email";
      showResetMode(defaultMode);
      $("reset-dialog").showModal();
    });

    document.querySelectorAll("[data-reset-mode]").forEach((btn) => {
      btn.addEventListener("click", () => showResetMode(btn.dataset.resetMode));
    });

    $("forgot-email-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errEl = $("forgot-email-error");
      const okEl = $("forgot-email-success");
      errEl.classList.add("hidden");
      okEl.classList.add("hidden");
      const btn = $("forgot-email-submit-btn");
      btn.disabled = true;
      try {
        const res = await api("/api/auth/forgot-password", {
          method: "POST",
          body: JSON.stringify({ email: $("forgot-email-input").value.trim() }),
        });
        okEl.textContent = res.message || "Reset link sent!";
        okEl.classList.remove("hidden");
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
      } finally {
        btn.disabled = false;
      }
    });

    $("admin-reset-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errEl = $("admin-reset-error");
      errEl.classList.add("hidden");
      const btn = $("admin-reset-submit-btn");
      btn.disabled = true;
      try {
        const res = await api("/api/auth/admin-reset", {
          method: "POST",
          body: JSON.stringify({
            email: $("admin-reset-email").value.trim(),
            recovery_key: $("admin-reset-key").value.trim(),
            password: $("admin-reset-password").value,
          }),
        });
        state.account = res.account;
        state.audits = res.audits || [];
        state.leads = res.leads || [];
        renderAccountUI();
        renderHistory();
        $("reset-dialog").close();
        showBanner(`Password updated! You are signed in as ${state.account.email} (${state.account.limits.name}).`, "success");
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
      } finally {
        btn.disabled = false;
      }
    });

    $("redeem-reset-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errEl = $("redeem-reset-error");
      errEl.classList.add("hidden");
      const pw = $("redeem-new-password").value;
      const confirmPw = $("redeem-confirm-password").value;
      if (pw !== confirmPw) {
        errEl.textContent = "Passwords do not match.";
        errEl.classList.remove("hidden");
        return;
      }
      const btn = $("redeem-reset-submit-btn");
      btn.disabled = true;
      try {
        const res = await api("/api/auth/reset-password", {
          method: "POST",
          body: JSON.stringify({
            token: $("redeem-reset-token").value.trim(),
            password: pw,
          }),
        });
        state.account = res.account;
        state.audits = res.audits || [];
        state.leads = res.leads || [];
        renderAccountUI();
        renderHistory();
        $("reset-dialog").close();
        window.history.replaceState({}, "", "/");
        showBanner(`Password reset complete! Signed in as ${state.account.email} (${state.account.limits.name}).`, "success");
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
      } finally {
        btn.disabled = false;
      }
    });

    window._openTokenResetDialog = (token) => {
      $("redeem-reset-token").value = token;
      $("redeem-new-password").value = "";
      $("redeem-confirm-password").value = "";
      showResetMode("token");
      $("reset-dialog").showModal();
    };

    $("auth-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errEl = $("auth-error");
      errEl.classList.add("hidden");
      const email = $("auth-email").value.trim();
      const password = $("auth-password").value;
      const endpoint = state.authMode === "register" ? "/api/auth/register" : "/api/auth/login";
      const submitBtn = $("auth-submit-btn");
      submitBtn.disabled = true;
      try {
        const res = await api(endpoint, {
          method: "POST",
          body: JSON.stringify({ email, password }),
        });
        state.account = res.account;
        state.audits = res.audits || [];
        state.leads = res.leads || [];
        renderAccountUI();
        renderHistory();
        $("auth-dialog").close();
        showBanner(
          state.authMode === "register"
            ? `Account created for ${state.account.email}. Your workspace & subscription are saved!`
            : `Signed in as ${state.account.email} (${state.account.limits.name} plan).`,
          "success"
        );
        if (state.currentAudit?.id) {
          const exists = state.audits.some((a) => a.id === state.currentAudit.id);
          if (!exists) {
            state.currentAudit = null;
            $("results-section").classList.add("hidden");
          }
        }
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove("hidden");
      } finally {
        submitBtn.disabled = false;
      }
    });

    $("account-logout-btn").addEventListener("click", async () => {
      try {
        const res = await api("/api/auth/logout", { method: "POST", body: "{}" });
        state.account = res.account;
        state.audits = [];
        state.leads = [];
        state.currentAudit = null;
        $("results-section").classList.add("hidden");
        renderAccountUI();
        renderHistory();
        $("account-dialog").close();
        showBanner("Signed out cleanly. You are now browsing as a guest.", "info");
      } catch (err) {
        showBanner(err.message, "error");
      }
    });

    // Checkout form
    $("checkout-form").addEventListener("submit", handleCheckoutSubmit);

    // Account settings form
    $("account-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const fb = $("account-feedback");
      const payload = { email: $("acct-email").value.trim() };
      if (state.account?.plan === "agency") {
        payload.agency_name = $("acct-agency-name").value.trim();
        payload.agency_tagline = $("acct-agency-tagline").value.trim();
      }
      try {
        const res = await api("/api/account/update", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        state.account = res.account;
        renderAccountUI();
        fb.textContent = "Workspace settings saved.";
      } catch (err) {
        fb.textContent = err.message;
      }
    });

    $("account-downgrade-btn").addEventListener("click", async () => {
      try {
        const res = await api("/api/account/update", {
          method: "POST",
          body: JSON.stringify({ downgrade_to_free: true }),
        });
        state.account = res.account;
        renderAccountUI();
        if (state.currentAudit?.id) {
          const refreshed = await api(`/api/audits/${encodeURIComponent(state.currentAudit.id)}`);
          renderAudit(refreshed.audit);
        }
        showBanner("Switched back to Starter (Free) plan in Demo Mode.", "info");
      } catch (err) {
        showBanner(err.message, "error");
      }
    });

    $("account-portal-btn").addEventListener("click", async () => {
      try {
        const res = await api("/api/billing/portal", { method: "POST", body: "{}" });
        if (res.portal_url) {
          window.location.href = res.portal_url;
        } else {
          showBanner(res.message || "Billing portal unavailable in demo mode.", "info");
        }
      } catch (err) {
        showBanner(err.message, "error");
      }
    });

    setupDialog("checkout-dialog");
    setupDialog("account-dialog");
    setupDialog("auth-dialog");
    setupDialog("reset-dialog");
  }

  /* ---------------- Bootstrap ---------------- */
  async function init() {
    initTheme();
    bindEvents();
    updatePricingDisplay();

    try {
      const data = await api("/api/bootstrap");
      state.account = data.account;
      state.plans = data.plans;
      state.billing = data.billing;
      state.database = data.database || { engine: "sqlite", persistent: false };
      state.mailer = data.mailer || { configured: false, provider: "none", has_admin_reset_key: false };
      state.samples = data.samples || [];
      state.audits = data.audits || [];
      state.leads = data.leads || [];

      $("sample-select").innerHTML = state.samples
        .map((s) => `<option value="${escapeHtml(s.id)}">${escapeHtml(s.label)}</option>`)
        .join("");

      renderAccountUI();
      renderHistory();

      // Handle password reset link (?reset_token=...)
      const params = new URLSearchParams(window.location.search);
      if (params.get("reset_token") && typeof window._openTokenResetDialog === "function") {
        window._openTokenResetDialog(params.get("reset_token"));
      } else if (params.get("checkout") === "success") {
        const sid = params.get("session_id");
        if (sid) {
          try {
            const verified = await api("/api/checkout/verify-session", {
              method: "POST",
              body: JSON.stringify({ session_id: sid }),
            });
            if (verified.activated && verified.account) {
              state.account = verified.account;
              renderAccountUI();
              const pwTip = state.account.has_password
                ? ""
                : " Click 'Sign In' -> Create Account to save a password so you can access your plan from any device.";
              showBanner(
                `Payment confirmed! SitePulse ${state.account.limits.name} is now active.${pwTip}`,
                "success"
              );
              window.history.replaceState({}, "", "/");
            } else {
              showBanner("Payment received! Finalizing your subscription with Stripe...", "success");
            }
          } catch (verifyErr) {
            showBanner(`Payment received, but verification failed: ${verifyErr.message}`, "error");
          }
        } else {
          showBanner("Payment received! Your subscription is active.", "success");
        }
      } else if (params.get("checkout") === "canceled") {
        showBanner("Checkout was canceled. You can upgrade anytime.", "info");
      }
    } catch (err) {
      showBanner(`Could not initialize SitePulse: ${err.message}`, "error");
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
