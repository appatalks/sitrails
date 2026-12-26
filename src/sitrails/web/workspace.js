export function initializeWorkspace({onError}) {
  const workspace = document.getElementById("trail-workspace");
  const desktop = window.matchMedia("(min-width: 761px)");
  const storageKey = "sitrails.workspace-widths";
  const minimum = {trails: 150, inspector: 180};
  const handles = {
    trails: document.getElementById("trail-resizer"),
    inspector: document.getElementById("inspector-resizer"),
  };
  let requested = {trails: null, inspector: null};
  let drag = null;
  let storage = null;
  try {
    storage = window.localStorage;
  } catch {}

  if (storage) {
    try {
      const raw = storage.getItem(storageKey);
      if (raw !== null) {
        const saved = JSON.parse(raw);
        if (!saved || !Object.keys(minimum).every((side) =>
          saved[side] === null ||
          (Number.isInteger(saved[side]) && saved[side] >= minimum[side] && saved[side] <= 1200)
        )) throw new SyntaxError("Invalid panel widths");
        requested = {trails: saved.trails, inspector: saved.inspector};
      }
    } catch (failure) {
      onError(failure instanceof SyntaxError
        ? "Saved panel sizes could not be restored. Default widths are being used."
        : "Browser storage is unavailable. Default panel widths are being used.");
    }
  } else {
    onError("Browser storage is unavailable. Default panel widths are being used.");
  }

  function sizes() {
    return {
      trails: document.getElementById("trail-column").getBoundingClientRect().width,
      inspector: document.getElementById("inspector").getBoundingClientRect().width,
    };
  }

  function available() {
    return Math.floor(workspace.clientWidth - 12 - 200);
  }

  function layout() {
    if (!desktop.matches || workspace.clientWidth === 0) return;
    const budget = available();
    const style = getComputedStyle(workspace);
    const widths = {
      trails: requested.trails ?? (parseFloat(style.getPropertyValue("--default-trail-width")) || 245),
      inspector: requested.inspector ?? (parseFloat(style.getPropertyValue("--default-inspector-width")) || 305),
    };
    if (widths.trails + widths.inspector > budget) {
      const extra = Math.max(0, budget - minimum.trails - minimum.inspector);
      const wanted = widths.trails + widths.inspector - minimum.trails - minimum.inspector;
      widths.trails = minimum.trails + Math.floor(extra * (widths.trails - minimum.trails) / (wanted || 1));
      widths.inspector = minimum.inspector + extra - (widths.trails - minimum.trails);
    }
    workspace.style.setProperty("--trail-width", `${widths.trails}px`);
    workspace.style.setProperty("--inspector-width", `${widths.inspector}px`);
    for (const [side, handle] of Object.entries(handles)) {
      const other = side === "trails" ? "inspector" : "trails";
      handle.setAttribute("aria-valuemin", minimum[side]);
      handle.setAttribute("aria-valuemax", Math.min(1200, budget - widths[other]));
      handle.setAttribute("aria-valuenow", widths[side]);
      handle.setAttribute("aria-valuetext", `${widths[side]} pixels`);
    }
  }

  function save() {
    if (!storage) return;
    try {
      storage.setItem(storageKey, JSON.stringify(requested));
    } catch {
      onError("Panel sizes changed, but this browser could not save them.");
    }
  }

  function resize(side, width, current) {
    const other = side === "trails" ? "inspector" : "trails";
    requested = {...current, [side]: Math.round(Math.max(minimum[side],
      Math.min(width, 1200, available() - current[other])))};
    layout();
  }

  function finishDrag() {
    if (!drag) return;
    drag = null;
    workspace.classList.remove("resizing");
    save();
  }

  for (const [side, handle] of Object.entries(handles)) {
    handle.addEventListener("pointerdown", (event) => {
      if (!desktop.matches || !event.isPrimary || event.button !== 0) return;
      event.preventDefault();
      handle.focus();
      handle.setPointerCapture(event.pointerId);
      drag = {side, pointerId: event.pointerId, x: event.clientX, widths: sizes()};
      workspace.classList.add("resizing");
    });
    handle.addEventListener("pointermove", (event) => {
      if (!drag || drag.pointerId !== event.pointerId || drag.side !== side) return;
      const direction = side === "trails" ? 1 : -1;
      resize(side, drag.widths[side] + direction * (event.clientX - drag.x), drag.widths);
    });
    handle.addEventListener("pointerup", finishDrag);
    handle.addEventListener("pointercancel", finishDrag);
    handle.addEventListener("lostpointercapture", finishDrag);
    handle.addEventListener("dblclick", () => {
      requested[side] = null;
      layout();
      save();
    });
    handle.addEventListener("keydown", (event) => {
      if (!desktop.matches) return;
      if (!["ArrowLeft", "ArrowRight", "Home", "End", "Enter"].includes(event.key)) return;
      event.preventDefault();
      if (event.key === "Enter") {
        requested[side] = null;
        layout();
      } else {
        const current = sizes();
        const other = side === "trails" ? "inspector" : "trails";
        const step = event.shiftKey ? 50 : 10;
        const direction = (event.key === "ArrowRight" ? 1 : -1) * (side === "trails" ? 1 : -1);
        const width = event.key === "Home" ? minimum[side] :
          event.key === "End" ? available() - current[other] : current[side] + direction * step;
        resize(side, width, current);
      }
      save();
    });
  }
  desktop.addEventListener("change", () => {finishDrag(); layout();});
  new ResizeObserver(layout).observe(workspace);
  layout();
}
