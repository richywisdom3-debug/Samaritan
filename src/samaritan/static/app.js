// Minimal, dependency-free front-end for the SAMARITAN workspace.
// Every action calls a real API endpoint and renders the real response.

const toast = document.getElementById("toast");

function notify(message, isError = false) {
  if (!toast) return;
  toast.textContent = message;
  toast.classList.toggle("error", isError);
  toast.classList.add("show");
  clearTimeout(notify._timer);
  notify._timer = setTimeout(() => toast.classList.remove("show"), 5000);
}

function describeError(payload, status) {
  if (payload && payload.error) {
    const err = payload.error;
    return `${err.code || "ERROR"}: ${err.message || ""}`.trim();
  }
  if (payload && payload.detail) return String(payload.detail);
  return `Request failed (HTTP ${status})`;
}

async function api(method, path, body) {
  const options = { method, headers: { "Content-Type": "application/json" } };
  if (body !== undefined) options.body = JSON.stringify(body);
  const response = await fetch(path, options);
  const text = await response.text();
  let payload = null;
  if (text) {
    try { payload = JSON.parse(text); } catch { payload = text; }
  }
  if (!response.ok) throw new Error(describeError(payload, response.status));
  return payload;
}

function busy(button, on, label) {
  if (!button) return;
  if (on) {
    button.dataset.original = button.textContent;
    button.disabled = true;
    button.textContent = label || "Working…";
  } else {
    button.disabled = false;
    if (button.dataset.original) button.textContent = button.dataset.original;
  }
}

// ------------------------------------------------------------- audit delete
document.querySelectorAll("[data-delete-audit]").forEach((button) => {
  button.addEventListener("click", async () => {
    const auditId = button.dataset.deleteAudit;
    if (!window.confirm(`Delete audit ${auditId} and everything derived from it?`)) return;
    busy(button, true, "Deleting…");
    try {
      await api("DELETE", `/api/audits/${auditId}`);
      notify(`Audit ${auditId} deleted`);
      if (button.closest("tr")) button.closest("tr").remove();
      else window.location.href = "/audits";
    } catch (error) {
      notify(error.message, true);
      busy(button, false);
    }
  });
});

// ---------------------------------------------------------------- audit runs
document.querySelectorAll("[data-run-audit]").forEach((button) => {
  button.addEventListener("click", async () => {
    const auditId = button.dataset.runAudit;
    const resume = button.dataset.resume === "1";
    busy(button, true, "Running…");
    try {
      const result = await api("POST", `/api/audits/${auditId}/run`, { resume });
      if (result.status === "COMPLETE") {
        notify(`Audit complete in ${result.duration_ms} ms`);
      } else {
        const message = result.error ? describeError({ error: result.error }, 200) : result.status;
        notify(`Audit ${result.status}: ${message}`, true);
      }
      setTimeout(() => window.location.reload(), 700);
    } catch (error) {
      notify(error.message, true);
      busy(button, false);
    }
  });
});

// ------------------------------------------------------------ finding actions
document.querySelectorAll("[data-transition]").forEach((button) => {
  button.addEventListener("click", async () => {
    const findingId = button.dataset.finding;
    const state = button.dataset.transition;
    const reason = window.prompt(`Reason for moving to ${state}:`, "") ?? null;
    if (reason === null) return;
    busy(button, true, "Updating…");
    try {
      await api("POST", `/api/findings/${findingId}/transition`, {
        state,
        reason,
        actor: "human:operator",
      });
      notify(`Moved to ${state}`);
      setTimeout(() => window.location.reload(), 500);
    } catch (error) {
      notify(error.message, true);
      busy(button, false);
    }
  });
});

document.querySelectorAll("[data-verify]").forEach((button) => {
  button.addEventListener("click", async () => {
    const findingId = button.dataset.verify;
    busy(button, true, "Executing PoC…");
    try {
      const result = await api("POST", `/api/findings/${findingId}/verify`, {});
      const ok = result.outcome === "DEMONSTRATED";
      const detail = result.blocked_reason || result.consequence || "";
      notify(`${result.outcome} (${result.engine}) — ${detail}`, !ok);
      setTimeout(() => window.location.reload(), 900);
    } catch (error) {
      notify(error.message, true);
      busy(button, false);
    }
  });
});

document.querySelectorAll("[data-review]").forEach((button) => {
  button.addEventListener("click", async () => {
    const findingId = button.dataset.review;
    const verdict = button.dataset.verdict;
    const reviewer = window.prompt("Reviewer identity (must differ from the creator):", "human:") ?? null;
    if (!reviewer) return;
    const rationale = window.prompt("Review rationale:", "") ?? "";
    busy(button, true, "Recording…");
    try {
      await api("POST", `/api/findings/${findingId}/review`, { reviewer, verdict, rationale });
      notify(`Review recorded: ${verdict}`);
      setTimeout(() => window.location.reload(), 500);
    } catch (error) {
      notify(error.message, true);
      busy(button, false);
    }
  });
});

document.querySelectorAll("[data-report-finding]").forEach((button) => {
  button.addEventListener("click", async () => {
    const findingId = button.dataset.reportFinding;
    const auditId = button.dataset.audit;
    busy(button, true, "Generating…");
    try {
      const result = await api("POST", `/api/findings/${findingId}/reports`, {
        audit_id: auditId,
        formats: ["md", "html", "json", "pdf"],
      });
      const gaps = result.validation && result.validation.gaps;
      notify(
        `Generated ${result.files.length} files` +
          (gaps && gaps.length ? ` — incomplete: ${gaps.join(", ")}` : ""),
      );
      setTimeout(() => window.location.reload(), 700);
    } catch (error) {
      notify(error.message, true);
      busy(button, false);
    }
  });
});

document.querySelectorAll("[data-report-audit]").forEach((button) => {
  button.addEventListener("click", async () => {
    const auditId = button.dataset.reportAudit;
    busy(button, true, "Generating…");
    try {
      const result = await api("POST", `/api/audits/${auditId}/reports`, {
        formats: ["md", "html", "json", "pdf"],
      });
      notify(`Generated ${result.files.length} audit report files`);
      setTimeout(() => window.location.reload(), 700);
    } catch (error) {
      notify(error.message, true);
      busy(button, false);
    }
  });
});

// ------------------------------------------------------------ audit creation
const auditForm = document.getElementById("audit-form");
if (auditForm) {
  auditForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = auditForm.querySelector("button[type=submit]");
    const data = new FormData(auditForm);
    busy(submit, true, "Creating…");
    try {
      const audit = await api("POST", "/api/audits", {
        name: data.get("name"),
        repository_url: data.get("repository_url"),
        program_snapshot_id: data.get("program_snapshot_id"),
      });
      notify(`Audit ${audit.id} created`);
      window.location.href = `/audits/${audit.id}`;
    } catch (error) {
      notify(error.message, true);
      busy(submit, false);
    }
  });
}

// ----------------------------------------------------------- program fetching
const programForm = document.getElementById("program-form");
if (programForm) {
  programForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = programForm.querySelector("button[type=submit]");
    const data = new FormData(programForm);
    busy(submit, true, "Retrieving…");
    try {
      const snapshot = await api("POST", "/api/programs/fetch", {
        slug: data.get("slug"),
        allow_network: true,
      });
      notify(`Snapshot ${snapshot.id} (v${snapshot.version}, ${snapshot.status})`);
      setTimeout(() => window.location.reload(), 700);
    } catch (error) {
      notify(error.message, true);
      busy(submit, false);
    }
  });
}

// --------------------------------------------------------------- scope gate
const scopeForm = document.getElementById("scope-form");
if (scopeForm) {
  scopeForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = scopeForm.querySelector("button[type=submit]");
    const data = new FormData(scopeForm);
    busy(submit, true, "Evaluating…");
    try {
      const decision = await api("POST", "/api/scope/evaluate", {
        snapshot_id: data.get("snapshot_id"),
        audit_id: data.get("audit_id"),
        asset: data.get("asset"),
        activity: data.get("activity"),
      });
      const target = document.getElementById("scope-result");
      if (target) {
        target.innerHTML = `<span class="badge s-${decision.state}">${decision.state}</span>
          <div class="muted" style="margin-top:.4rem">${decision.rationale}</div>`;
      }
      notify(`${decision.state}`);
    } catch (error) {
      notify(error.message, true);
      busy(submit, false);
    }
  });
}

// ------------------------------------------------------------ impact mapping
const impactForm = document.getElementById("impact-form");
if (impactForm) {
  impactForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = impactForm.querySelector("button[type=submit]");
    const data = new FormData(impactForm);
    busy(submit, true, "Mapping…");
    try {
      await api("POST", `/api/findings/${impactForm.dataset.finding}/impact`, {
        snapshot_id: data.get("snapshot_id"),
        impact_id: data.get("impact_id"),
      });
      notify("Impact mapped from official policy wording");
      setTimeout(() => window.location.reload(), 600);
    } catch (error) {
      notify(error.message, true);
      busy(submit, false);
    }
  });
}

// -------------------------------------------------------------------- images
const imageForm = document.getElementById("image-form");
if (imageForm) {
  const fileInput = document.getElementById("image-file");
  const labelInput = document.getElementById("image-label");

  const fileToBase64 = (file) => new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ""));
    reader.onerror = () => reject(new Error("The browser could not read that file"));
    reader.readAsDataURL(file);
  });

  imageForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const submit = imageForm.querySelector("button[type=submit]");
    const file = fileInput.files && fileInput.files[0];
    if (!file) {
      notify("Choose an image first", true);
      return;
    }
    busy(submit, true, "Uploading…");
    try {
      const content = await fileToBase64(file);
      const image = await api("POST", `/api/findings/${imageForm.dataset.finding}/images`, {
        filename: file.name,
        label: (labelInput.value || "").trim(),
        content_base64: content,
      });
      notify(`Attached ${image.width}x${image.height} ${image.mime}`);
      const list = document.getElementById("image-list");
      if (list) {
        const empty = list.querySelector(".empty");
        if (empty) empty.remove();
        const figure = document.createElement("figure");
        figure.style.margin = "0 0 1rem";
        const link = document.createElement("a");
        link.href = `/api/images/${image.id}`;
        link.target = "_blank";
        link.rel = "noopener";
        const img = document.createElement("img");
        img.src = `/api/images/${image.id}`;
        img.alt = image.label || "attached evidence";
        img.style.cssText = "max-width:100%;border:1px solid var(--border,#2a2a2a);border-radius:6px";
        link.append(img);
        const caption = document.createElement("figcaption");
        caption.className = "muted mono";
        caption.style.cssText = "font-size:.8rem;margin-top:.3rem";
        caption.textContent =
          `${image.label} · ${image.width}x${image.height} · ${image.size} B · ` +
          `sha256 ${(image.sha256 || "").slice(0, 16)}…`;
        figure.append(link, caption);
        list.append(figure);
      }
      imageForm.reset();
    } catch (error) {
      notify(error.message, true);
    } finally {
      busy(submit, false);
    }
  });
}

document.querySelectorAll("[data-delete-image]").forEach((button) => {
  button.addEventListener("click", async () => {
    const id = button.dataset.deleteImage;
    if (!window.confirm("Remove this picture? This cannot be undone.")) return;
    busy(button, true, "Removing…");
    try {
      await api("DELETE", `/api/images/${id}`);
      const figure = button.closest("figure");
      if (figure) figure.remove();
      notify("Picture removed");
    } catch (error) {
      notify(error.message, true);
      busy(button, false);
    }
  });
});

// ------------------------------------------------------------------ console
const consoleForm = document.getElementById("console-form");
if (consoleForm) {
  const input = document.getElementById("console-input");
  const transcript = document.getElementById("transcript");
  const send = document.getElementById("console-send");

  document.querySelectorAll("[data-fill]").forEach((node) => {
    node.addEventListener("click", () => {
      input.value = node.dataset.fill;
      input.focus();
    });
  });

  const append = (message) => {
    const empty = transcript.querySelector(".empty");
    if (empty) empty.remove();
    const wrap = document.createElement("div");
    wrap.className = `msg ${message.role}`;
    const role = document.createElement("div");
    role.className = "msg-role";
    role.textContent = [message.role, message.provider && message.model
      ? `${message.provider}/${message.model}` : "", message.intent]
      .filter(Boolean).join(" · ");
    const body = document.createElement("pre");
    body.className = "msg-body";
    body.textContent = message.content;
    const meta = document.createElement("div");
    meta.className = "msg-meta";
    meta.textContent = message.ok === false ? "failed" : `${message.duration_ms} ms`;
    if (message.ok === false) wrap.classList.add("failed");
    wrap.append(role, body, meta);
    transcript.append(wrap);
    transcript.scrollTop = transcript.scrollHeight;
  };

  const submit = async () => {
    const text = input.value.trim();
    if (!text) return;
    append({ role: "operator", content: text, ok: true, duration_ms: 0 });
    input.value = "";
    busy(send, true, "…");
    try {
      const reply = await api("POST", "/api/console/say", { text, thread: "main" });
      append(reply);
    } catch (error) {
      append({ role: "assistant", content: error.message, ok: false, duration_ms: 0 });
    } finally {
      busy(send, false);
      input.focus();
    }
  };

  consoleForm.addEventListener("submit", (event) => {
    event.preventDefault();
    submit();
  });
  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      submit();
    }
  });
  transcript.scrollTop = transcript.scrollHeight;
}

// ------------------------------------------------------------ desktop control
const desktopStatus = document.getElementById("desktop-status");
if (desktopStatus) {
  const events = document.getElementById("desktop-events");

  const renderStatus = (status) => {
    const screen = status.screen && status.screen.width
      ? `${status.screen.width}x${status.screen.height}` : "no screen";
    const state = status.enabled ? "ENABLED" : "OFF";
    desktopStatus.textContent =
      `${state} · ${status.platform} · ${status.backend} · ${screen}` +
      (status.error ? ` · ${status.error}` : "");
  };

  const renderEvents = (list) => {
    if (!events) return;
    events.textContent = "";
    list.slice().reverse().forEach((item) => {
      const li = document.createElement("li");
      const mark = item.ok ? "ok" : "FAILED";
      const detail = Object.entries(item.detail || {})
        .map(([k, v]) => `${k}=${v}`).join(" ");
      li.textContent = `${item.action} ${detail} — ${mark}`;
      if (!item.ok) li.style.color = "var(--destructive, #d9534f)";
      events.append(li);
    });
  };

  const refresh = async () => {
    try {
      renderStatus(await api("GET", "/api/desktop/status"));
      const payload = await api("GET", "/api/desktop/events?limit=8");
      renderEvents(payload.events || []);
    } catch (error) {
      desktopStatus.textContent = `unavailable: ${error.message}`;
    }
  };

  document.querySelectorAll("[data-desktop]").forEach((button) => {
    button.addEventListener("click", async () => {
      const action = button.dataset.desktop;
      busy(button, true, "…");
      try {
        if (action === "screenshot") {
          const result = await api("POST", "/api/desktop/screenshot", { label: "gui" });
          notify(`Captured ${result.width}x${result.height}`);
        } else if (action === "stop") {
          const result = await api("POST", "/api/desktop/stop");
          notify(result.released ? "All keys and buttons released" : "Release failed", !result.released);
        }
        await refresh();
      } catch (error) {
        notify(error.message, true);
      } finally {
        busy(button, false);
      }
    });
  });

  refresh();
  // Poll slowly: this is status, not a live channel, and the operator's CPU matters
  // more than a perfectly fresh label.
  setInterval(refresh, 10000);
}

// --------------------------------------------------------------- onboarding
(function initOnboarding() {
  const restartButton = document.getElementById("restart-tutorial");
  if (restartButton) {
    restartButton.addEventListener("click", async () => {
      busy(restartButton, true, "Restarting…");
      try {
        await api("POST", "/api/onboarding", { action: "restart" });
        window.location.href = "/";
      } catch (error) {
        notify(error.message, true);
        busy(restartButton, false);
      }
    });
  }

  const overlay = document.getElementById("onboarding-overlay");
  if (!overlay) return;

  const panels = Array.from(overlay.querySelectorAll("[data-onboarding-step]"));
  if (!panels.length) return;
  const props = {
    step: Number(overlay.dataset.step || 0),
    mode: overlay.dataset.mode || "beginner",
    active: true,
    pending: null,
  };
  if (!Number.isInteger(props.step) || props.step < 0 || props.step >= panels.length) props.step = 0;

  // Background elements made inert while the modal is open, so Tab cannot
  // escape into the page behind the tutorial.
  const background = Array.from(document.body.children).filter(
    (el) => el !== overlay && el.tagName !== "SCRIPT" && el.id !== "toast"
  );
  const setBackgroundInert = (on) => {
    background.forEach((el) => {
      if (on) {
        el.setAttribute("inert", "");
        el.setAttribute("aria-hidden", "true");
      } else {
        el.removeAttribute("inert");
        el.removeAttribute("aria-hidden");
      }
    });
  };
  setBackgroundInert(true);

  const focusable = () =>
    Array.from(
      overlay.querySelectorAll(
        'button:not([disabled]), a[href], summary, [tabindex]:not([tabindex="-1"])'
      )
    ).filter((el) => !el.hidden && !el.closest("[hidden]"));

  const title = document.getElementById("onboarding-title");
  const progressBar = document.getElementById("onboarding-progress-bar");
  const progressText = document.getElementById("onboarding-progress-text");
  const progressMeter = overlay.querySelector(".onboarding-progress");
  const stepContainer = document.getElementById("onboarding-step");
  const controls = overlay.querySelector(".onboarding-controls");
  const hint = overlay.querySelector(".onboarding-hint");
  const completion = document.getElementById("onboarding-completion");
  const prevBtn = document.getElementById("onboarding-prev");
  const nextBtn = document.getElementById("onboarding-next");
  const resumeNote = overlay.querySelector("[data-onboarding-resume-note]");
  const modeButtons = Array.from(overlay.querySelectorAll("[data-onboarding-mode]"));

  const clearHighlight = () => {
    document.querySelectorAll(".onboarding-highlight").forEach((el) => {
      el.classList.remove("onboarding-highlight");
    });
  };

  const renderMode = () => {
    overlay.dataset.mode = props.mode;
    modeButtons.forEach((button) => {
      button.setAttribute("aria-pressed", String(button.dataset.onboardingMode === props.mode));
    });
  };

  const highlightTarget = (panel) => {
    clearHighlight();
    const selectors = String(panel.dataset.targets || "").split("|").filter(Boolean);
    let target = null;
    for (const selector of selectors) {
      try {
        target = document.querySelector(selector);
      } catch {
        target = null;
      }
      if (target) break;
    }
    const note = panel.querySelector("[data-onboarding-target-note]");
    if (target) {
      target.classList.add("onboarding-highlight");
      target.scrollIntoView({ block: "center", behavior: "smooth" });
      if (note) {
        note.hidden = true;
        note.textContent = "";
      }
    } else if (note) {
      note.hidden = false;
      note.textContent =
        "The highlighted element is not on this page; use the link in this step to open the relevant area.";
    }
  };

  const renderStep = () => {
    panels.forEach((panel, index) => {
      panel.hidden = index !== props.step;
    });
    const panel = panels[props.step];
    if (title) title.textContent = panel.dataset.stepTitle || `Step ${props.step + 1}`;
    const percent = ((props.step + 1) / panels.length) * 100;
    if (progressBar) progressBar.style.width = `${percent}%`;
    if (progressText) progressText.textContent = `Step ${props.step + 1} of ${panels.length}`;
    if (progressMeter) {
      progressMeter.setAttribute("aria-valuenow", String(props.step + 1));
      progressMeter.setAttribute("aria-valuemax", String(panels.length));
    }
    if (prevBtn) prevBtn.disabled = props.step === 0;
    if (nextBtn) nextBtn.textContent = props.step === panels.length - 1 ? "Finish tutorial" : "Next";
    if (resumeNote) {
      resumeNote.textContent = props.step > 0 ? `Resuming step ${props.step + 1}` : "First launch";
    }
    renderMode();
    highlightTarget(panel);
  };

  const setControlsDisabled = (disabled) => {
    [prevBtn, nextBtn, ...overlay.querySelectorAll("[data-onboarding-action]")].forEach((el) => {
      if (el) el.disabled = disabled;
    });
  };

  const closeOverlay = () => {
    props.active = false;
    clearHighlight();
    setBackgroundInert(false);
    overlay.remove();
  };

  const runExclusive = async (task) => {
    if (props.pending) return undefined;
    setControlsDisabled(true);
    props.pending = task;
    try {
      return await task();
    } finally {
      props.pending = null;
      if (props.active && overlay.isConnected) setControlsDisabled(false);
      renderStep();
    }
  };

  const goStep = async (nextStep) => {
    if (!props.active || props.pending) return;
    if (nextStep < 0 || nextStep >= panels.length) return;
    await runExclusive(async () => {
      try {
        await api("POST", "/api/onboarding", { action: "go", step: nextStep });
        if (props.step !== nextStep) {
          // The UI had not yet caught up (e.g. a rapid click landed first);
          // bring the persisted step into view rather than stranding the user.
          props.step = nextStep;
          renderStep();
        }
      } catch (error) {
        notify(error.message, true);
      }
    });
  };

  const finish = async () => {
    if (!props.active || props.pending) return;
    await runExclusive(async () => {
      try {
        await api("POST", "/api/onboarding", { action: "complete" });
      } catch (error) {
        notify(error.message, true);
        return;
      }
      props.active = false;
      clearHighlight();
      if (stepContainer) stepContainer.hidden = true;
      if (controls) controls.hidden = true;
      if (hint) hint.hidden = true;
      if (progressBar) progressBar.style.width = "100%";
      if (progressText) progressText.textContent = "Completed";
      if (progressMeter) progressMeter.setAttribute("aria-valuenow", String(panels.length));
      if (title) title.textContent = "Tutorial complete";
      if (completion) {
        completion.hidden = false;
        const closeButton = completion.querySelector("[data-onboarding-action='close']");
        if (closeButton) closeButton.focus();
      }
    });
  };

  const pause = async () => {
    if (!props.active || props.pending) return;
    await runExclusive(async () => {
      try {
        await api("POST", "/api/onboarding", { action: "pause", step: props.step });
      } catch (error) {
        notify(error.message, true);
        return;
      }
      closeOverlay();
      notify("Tutorial paused — reload or Restart Tutorial in Config to resume.");
    });
  };

  const skip = async () => {
    if (!props.active || props.pending) return;
    await runExclusive(async () => {
      try {
        await api("POST", "/api/onboarding", { action: "skip" });
      } catch (error) {
        notify(error.message, true);
        return;
      }
      closeOverlay();
      notify("Tutorial skipped — restart anytime from Config.");
    });
  };

  const changeMode = async (nextMode) => {
    if (props.pending) return;
    const apply = async () => {
      try {
        await api("POST", "/api/onboarding", { action: "set_mode", mode: nextMode });
        props.mode = nextMode;
        renderMode();
        notify(`Learning mode: ${nextMode}`);
      } catch (error) {
        notify(error.message, true);
      }
    };
    // Mode changes do not block navigation for long; serialize them through the
    // same exclusive slot so a mode POST and a step POST cannot overlap.
    await runExclusive(apply);
  };

  const runDemo = async (button) => {
    const panel = button.closest("[data-onboarding-step]");
    const output = panel ? panel.querySelector("[data-onboarding-demo-output]") : null;
    if (!output) return;
    busy(button, true, "Loading simulated demo…");
    try {
      const demo = await api("GET", "/api/onboarding/demo");
      output.textContent = "";
      const label = document.createElement("div");
      label.className = "demo-label";
      label.textContent = demo.label;
      output.append(label);
      const notice = document.createElement("p");
      notice.textContent = demo.notice;
      output.append(notice);
      const list = document.createElement("ol");
      (demo.steps || []).forEach((item) => {
        const li = document.createElement("li");
        const strong = document.createElement("strong");
        strong.textContent = `${item.stage}: `;
        li.append(strong, document.createTextNode(item.detail));
        list.append(li);
      });
      output.append(list);
      if (demo.sample_finding) {
        const pre = document.createElement("pre");
        pre.textContent = JSON.stringify(demo.sample_finding, null, 2);
        output.append(pre);
      }
      output.hidden = false;
    } catch (error) {
      notify(error.message, true);
    } finally {
      busy(button, false);
    }
  };

  overlay.addEventListener("click", (event) => {
    const actionButton = event.target.closest("[data-onboarding-action]");
    if (actionButton) {
      const action = actionButton.dataset.onboardingAction;
      if (action === "next") {
        if (props.step === panels.length - 1) finish();
        else goStep(props.step + 1);
      } else if (action === "previous") {
        goStep(props.step - 1);
      } else if (action === "skip") {
        skip();
      } else if (action === "pause") {
        pause();
      } else if (action === "close") {
        closeOverlay();
      }
      return;
    }
    const modeButton = event.target.closest("[data-onboarding-mode]");
    if (modeButton) {
      changeMode(modeButton.dataset.onboardingMode);
      return;
    }
    const demoButton = event.target.closest("[data-onboarding-demo]");
    if (demoButton) runDemo(demoButton);
  });

  document.addEventListener("keydown", (event) => {
    if (!props.active || !overlay.isConnected) return;
    if (event.key === "Tab") {
      const items = focusable();
      if (!items.length) return;
      const first = items[0];
      const last = items[items.length - 1];
      const current = document.activeElement;
      if (event.shiftKey && (current === first || !overlay.contains(current))) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && (current === last || !overlay.contains(current))) {
        event.preventDefault();
        first.focus();
      }
      return;
    }
    const tag = (document.activeElement && document.activeElement.tagName) || "";
    if (["INPUT", "TEXTAREA", "SELECT"].includes(tag)) return;
    if (event.key === "Escape") {
      event.preventDefault();
      pause();
    } else if (event.key === "ArrowRight") {
      event.preventDefault();
      if (props.step === panels.length - 1) finish();
      else goStep(props.step + 1);
    } else if (event.key === "ArrowLeft") {
      event.preventDefault();
      goStep(props.step - 1);
    }
  });

  renderStep();
  overlay.focus();
})();
