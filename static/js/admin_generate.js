document.addEventListener("DOMContentLoaded", () => {
  const feedbackEl = document.getElementById("gen-feedback");
  function showFeedback(message, isError = false) {
    feedbackEl.textContent = message;
    feedbackEl.className = isError ? "notice-banner feedback-error" : "notice-banner";
    feedbackEl.classList.remove("hidden");
  }
  function clearFeedback() {
    feedbackEl.classList.add("hidden");
    feedbackEl.textContent = "";
  }

  // ==========================================================
  // STEP 1: INTERACTIVE DRAG-AND-DROP CERTIFICATE EDITOR
  // ==========================================================
  const tplFileInput = document.getElementById("template-file-input");
  const tplUploadBtn = document.getElementById("upload-template-btn");
  const tplStatusPill = document.getElementById("template-status-pill");
  const placementWorkspace = document.getElementById("placement-workspace");

  const previewStage = document.getElementById("preview-stage");
  const previewImg = document.getElementById("preview-img");
  const previewPdfFrame = document.getElementById("preview-pdf-frame");
  const elementsLayer = document.getElementById("elements-layer");
  const editorGrid = document.getElementById("editor-grid");
  const guideV = document.getElementById("guide-v");
  const guideH = document.getElementById("guide-h");
  const canvasZoomWrap = document.getElementById("canvas-zoom-wrap");
  const previewDimsLabel = document.getElementById("preview-dims-label");

  const undoBtn = document.getElementById("undo-btn");
  const redoBtn = document.getElementById("redo-btn");
  const resetElBtn = document.getElementById("reset-el-btn");
  const deleteElBtn = document.getElementById("delete-el-btn");
  const addElementType = document.getElementById("add-element-type");
  const addElBtn = document.getElementById("add-el-btn");
  const zoomOutBtn = document.getElementById("zoom-out-btn");
  const zoomInBtn = document.getElementById("zoom-in-btn");
  const zoomLabel = document.getElementById("zoom-label");
  const toggleGrid = document.getElementById("toggle-grid");
  const toggleGuides = document.getElementById("toggle-guides");
  const restoreLayoutBtn = document.getElementById("restore-layout-btn");
  const savePlacementBtn = document.getElementById("save-placement-btn");
  const previewPdfLink = document.getElementById("preview-pdf-link");

  // Magic Eraser Controls
  const magicEraserToggleBtn = document.getElementById("magic-eraser-toggle-btn");
  const magicEraserBar = document.getElementById("magic-eraser-bar");
  const eraserCanvas = document.getElementById("eraser-canvas");
  const eraserBrushSize = document.getElementById("eraser-brush-size");
  const eraserBrushLabel = document.getElementById("eraser-brush-label");
  const eraserUndoBtn = document.getElementById("eraser-undo-btn");
  const eraserRedoBtn = document.getElementById("eraser-redo-btn");
  const eraserClearBtn = document.getElementById("eraser-clear-btn");
  const eraserApplyBtn = document.getElementById("eraser-apply-btn");
  const eraserToggleVersionBtn = document.getElementById("eraser-toggle-version-btn");
  const eraserRestoreOriginalBtn = document.getElementById("eraser-restore-original-btn");

  let eraserActive = false;
  let previewingOriginal = false;
  const eraserUndoStack = [];
  const eraserRedoStack = [];

  // Right-side property panel inputs
  const propTitle = document.getElementById("prop-panel-title");
  const propSub = document.getElementById("prop-panel-sub");
  const propFields = document.getElementById("prop-fields");
  const textOnlyProps = document.getElementById("text-only-props");
  const customTextWrap = document.getElementById("custom-text-wrap");
  const tplSampleName = document.getElementById("tpl-sample-name");
  const propX = document.getElementById("prop-x");
  const propY = document.getElementById("prop-y");
  const propW = document.getElementById("prop-w");
  const propH = document.getElementById("prop-h");
  const propTextTemplate = document.getElementById("prop-text-template");
  const propFont = document.getElementById("prop-font");
  const propSize = document.getElementById("prop-size");
  const propWeight = document.getElementById("prop-weight");
  const propColor = document.getElementById("prop-color");
  const propAlign = document.getElementById("prop-align");
  const propShrink = document.getElementById("prop-shrink");

  const propBgMode = document.getElementById("prop-bg-mode");
  const propBgColor = document.getElementById("prop-bg-color");
  const propBgHex = document.getElementById("prop-bg-hex");
  const propBgOpacity = document.getElementById("prop-bg-opacity");
  const propBgOpacityVal = document.getElementById("prop-bg-opacity-val");
  const propBgRadius = document.getElementById("prop-bg-radius");
  const propBgPadding = document.getElementById("prop-bg-padding");
  const propBgWidth = document.getElementById("prop-bg-width");
  const propBgHeight = document.getElementById("prop-bg-height");
  const propBgHAlign = document.getElementById("prop-bg-h-align");
  const propBgVAlign = document.getElementById("prop-bg-v-align");
  const propBgTransparentBtn = document.getElementById("prop-bg-transparent-btn");
  const propBgResetBtn = document.getElementById("prop-bg-reset-btn");

  let activeTemplate = window.CERTITRUST_ACTIVE_TEMPLATE || null;
  let templateUploaded = Boolean(activeTemplate);
  let elements = activeTemplate && Array.isArray(activeTemplate.elements)
    ? JSON.parse(JSON.stringify(activeTemplate.elements))
    : [];
  let selectedId = elements.length > 0 ? elements[0].id : null;
  let zoomLevel = 1.0;

  function setEditorVisible(visible) {
    if (!placementWorkspace) return;
    placementWorkspace.classList.toggle("hidden", !visible);
  }
  setEditorVisible(templateUploaded);

  const undoStack = [];
  const redoStack = [];

  function pushHistory() {
    undoStack.push(JSON.stringify(elements));
    if (undoStack.length > 40) undoStack.shift();
    redoStack.length = 0;
    updateHistoryButtons();
  }

  function updateHistoryButtons() {
    if (undoBtn) undoBtn.disabled = undoStack.length === 0;
    if (redoBtn) redoBtn.disabled = redoStack.length === 0;
  }

  function getSelected() {
    return elements.find((el) => el.id === selectedId) || null;
  }

  function sampleDisplayFor(el) {
    if (el.type === "participant_name") return (tplSampleName.value || "Participant Name").trim();
    if (el.type === "certificate_id") return "CTH2027-XXXXXXXX";
    if (el.type === "certificate_type") return "Participation";
    if (el.type === "issue_date") return new Date().toISOString().slice(0, 10);
    if (el.type === "custom_text") return el.text_template || "Custom Text";
    return "";
  }

  function hexToRgba(hex, alpha) {
    const clean = (hex || "#FFFFFF").replace("#", "");
    if (clean.length !== 6) return `rgba(255,255,255,${alpha})`;
    const r = parseInt(clean.slice(0, 2), 16);
    const g = parseInt(clean.slice(2, 4), 16);
    const b = parseInt(clean.slice(4, 6), 16);
    return `rgba(${r}, ${g}, ${b}, ${alpha})`;
  }

  function syncPropertyPanel() {
    const el = getSelected();
    if (!el || !activeTemplate) {
      propTitle.textContent = "Properties";
      propSub.textContent = "Click an element on the certificate to move, resize, or format it.";
      propFields.classList.add("hidden");
      return;
    }

    const pageW = Number(activeTemplate.page_width_pt) || 842;
    const pageH = Number(activeTemplate.page_height_pt) || 595;

    propTitle.textContent = el.label || el.type;
    propSub.textContent = "Drag on the certificate or enter exact point values below.";
    propFields.classList.remove("hidden");

    propX.value = Math.round(el.nx * pageW);
    propY.value = Math.round(el.ny * pageH);
    propW.value = Math.round(el.nw * pageW);
    propH.value = Math.round(el.nh * pageH);

    if (propBgMode) propBgMode.value = el.bg_mode || "default";
    const bgHex = el.bg_color || "#DCEEFF";
    if (propBgColor) propBgColor.value = bgHex;
    if (propBgHex) propBgHex.value = bgHex;
    const op = el.bg_opacity !== undefined ? Number(el.bg_opacity) : 1;
    if (propBgOpacity) propBgOpacity.value = String(op);
    if (propBgOpacityVal) propBgOpacityVal.textContent = `${Math.round(op * 100)}%`;
    if (propBgRadius) propBgRadius.value = el.bg_radius ?? 0;
    if (propBgPadding) propBgPadding.value = el.bg_padding ?? 0;
    if (propBgWidth) propBgWidth.value = el.bg_width ?? "";
    if (propBgHeight) propBgHeight.value = el.bg_height ?? "";
    if (propBgHAlign) propBgHAlign.value = el.bg_h_align || "center";
    if (propBgVAlign) propBgVAlign.value = el.bg_v_align || "middle";

    if (el.type === "qr_code") {
      textOnlyProps.classList.add("hidden");
    } else {
      textOnlyProps.classList.remove("hidden");
      propFont.value = el.font_family || "Helvetica";
      propSize.value = el.font_size || 24;
      propWeight.value = el.font_weight || "normal";
      propColor.value = el.font_color || "#0F2942";
      propAlign.value = el.text_align || "center";
      propShrink.checked = Boolean(el.auto_shrink);

      if (el.type === "custom_text") {
        customTextWrap.classList.remove("hidden");
        propTextTemplate.value = el.text_template || "";
      } else {
        customTextWrap.classList.add("hidden");
      }
    }
  }

  function renderElements() {
    if (!elementsLayer || !activeTemplate) return;
    const pageW = Number(activeTemplate.page_width_pt) || 842;
    const stageW = previewStage.clientWidth || pageW;
    const scale = stageW / pageW;

    const fontMap = {
      Helvetica: "Arial, Helvetica, sans-serif",
      "Times-Roman": "'Times New Roman', Times, serif",
      Courier: "'Courier New', Courier, monospace",
    };

    elementsLayer.innerHTML = "";
    elements.forEach((el) => {
      const box = document.createElement("div");
      box.className = "editor-el" + (el.id === selectedId ? " selected" : "");
      box.dataset.elId = el.id;
      box.style.left = `${el.nx * 100}%`;
      box.style.top = `${el.ny * 100}%`;
      box.style.width = `${el.nw * 100}%`;
      box.style.height = `${el.nh * 100}%`;

      if (el.bg_mode === "custom" && el.bg_color) {
        const bgLayer = document.createElement("div");
        const opacity = el.bg_opacity !== undefined ? Number(el.bg_opacity) : 1;
        const radiusPt = Number(el.bg_radius || 0);
        const padPt = Number(el.bg_padding || 0);
        bgLayer.style.position = "absolute";
        bgLayer.style.pointerEvents = "none";
        bgLayer.style.backgroundColor = hexToRgba(el.bg_color, opacity);
        bgLayer.style.borderRadius = `${radiusPt * scale}px`;
        bgLayer.style.zIndex = "0";

        if (el.bg_width && Number(el.bg_width) > 0) {
          bgLayer.style.width = `${Number(el.bg_width) * scale}px`;
          const ha = el.bg_h_align || "center";
          if (ha === "left") bgLayer.style.left = `${-padPt * scale}px`;
          else if (ha === "right") bgLayer.style.right = `${-padPt * scale}px`;
          else {
            bgLayer.style.left = "50%";
            bgLayer.style.transform = "translateX(-50%)";
          }
        } else {
          bgLayer.style.left = `${-padPt * scale}px`;
          bgLayer.style.right = `${-padPt * scale}px`;
        }

        if (el.bg_height && Number(el.bg_height) > 0) {
          bgLayer.style.height = `${Number(el.bg_height) * scale}px`;
          const va = el.bg_v_align || "middle";
          if (va === "top") bgLayer.style.top = `${-padPt * scale}px`;
          else if (va === "bottom") bgLayer.style.bottom = `${-padPt * scale}px`;
          else {
            bgLayer.style.top = "50%";
            bgLayer.style.transform = (bgLayer.style.transform ? bgLayer.style.transform + " " : "") + "translateY(-50%)";
          }
        } else {
          bgLayer.style.top = `${-padPt * scale}px`;
          bgLayer.style.bottom = `${-padPt * scale}px`;
        }
        box.appendChild(bgLayer);
      }

      if (el.type === "qr_code") {
        const qrInner = document.createElement("div");
        qrInner.className = "editor-el-qr";
        qrInner.style.position = "relative";
        qrInner.style.zIndex = "1";
        qrInner.textContent = "QR CODE";
        box.appendChild(qrInner);
      } else {
        const span = document.createElement("span");
        span.className = "editor-el-text";
        span.style.position = "relative";
        span.style.zIndex = "1";
        span.textContent = sampleDisplayFor(el);
        span.style.fontFamily = fontMap[el.font_family] || fontMap.Helvetica;
        span.style.fontWeight = el.font_weight === "bold" ? "700" : "400";
        span.style.fontSize = `${(Number(el.font_size) || 24) * scale}px`;
        span.style.color = el.font_color || "#0F2942";
        span.style.textAlign = el.text_align || "center";
        const va = el.bg_v_align || "middle";
        box.style.display = "flex";
        box.style.alignItems = va === "top" ? "flex-start" : va === "bottom" ? "flex-end" : "center";
        box.appendChild(span);
      }

      ["nw", "ne", "sw", "se"].forEach((dir) => {
        const h = document.createElement("div");
        h.className = `resize-handle handle-${dir}`;
        h.dataset.handle = dir;
        box.appendChild(h);
      });

      elementsLayer.appendChild(box);
    });

    if (previewPdfLink) {
      previewPdfLink.href = `/admin/api/templates/preview-pdf?sample_name=${encodeURIComponent(
        (tplSampleName.value || "Participant Name").trim()
      )}`;
    }
    syncPropertyPanel();
  }

  function renderTemplateBackground() {
    if (!activeTemplate || !previewStage) return;
    const pageW = Number(activeTemplate.page_width_pt) || 842;
    const pageH = Number(activeTemplate.page_height_pt) || 595;
    previewStage.style.aspectRatio = `${pageW} / ${pageH}`;
    previewDimsLabel.textContent = `Template size: ${pageW} × ${pageH} pt (${activeTemplate.file_type.toUpperCase()})`;

    const versionParam = previewingOriginal ? "&version=original" : "";
    const fileUrl = `/admin/api/templates/file?t=${Date.now()}${versionParam}`;
    if (activeTemplate.file_type === "pdf") {
      previewImg.classList.add("hidden");
      previewPdfFrame.src = `${fileUrl}#toolbar=0&navpanes=0&scrollbar=0`;
      previewPdfFrame.classList.remove("hidden");
    } else {
      previewPdfFrame.classList.add("hidden");
      previewImg.src = fileUrl;
      previewImg.classList.remove("hidden");
    }
    syncEraserVersionButtons();
    renderElements();
  }

  function syncEraserVersionButtons() {
    const isCleaned = Boolean(activeTemplate && activeTemplate.is_cleaned);
    if (eraserToggleVersionBtn) {
      eraserToggleVersionBtn.classList.toggle("hidden", !isCleaned);
      eraserToggleVersionBtn.textContent = previewingOriginal ? "Preview Cleaned" : "Preview Original";
    }
    if (eraserRestoreOriginalBtn) {
      eraserRestoreOriginalBtn.classList.toggle("hidden", !isCleaned);
    }
    if (magicEraserBar && isCleaned && !eraserActive) {
      magicEraserBar.classList.remove("hidden");
    }
  }

  // ==========================================================
  // MAGIC ERASER BRUSH CANVAS & INPAINTING CONTROLS
  // ==========================================================
  function initEraserCanvasSize() {
    if (!eraserCanvas || !previewStage) return;
    const rect = previewStage.getBoundingClientRect();
    if (rect.width > 0 && rect.height > 0) {
      eraserCanvas.width = Math.round(rect.width);
      eraserCanvas.height = Math.round(rect.height);
    }
  }

  function updateEraserHistoryButtons() {
    if (eraserUndoBtn) eraserUndoBtn.disabled = eraserUndoStack.length === 0;
    if (eraserRedoBtn) eraserRedoBtn.disabled = eraserRedoStack.length === 0;
  }

  function clearEraserCanvas() {
    if (!eraserCanvas) return;
    const ctx = eraserCanvas.getContext("2d");
    ctx.clearRect(0, 0, eraserCanvas.width, eraserCanvas.height);
  }

  function setEraserMode(enabled) {
    if (!activeTemplate) return;
    if (enabled && activeTemplate.file_type === "pdf") {
      showFeedback("Magic Eraser supports PNG and JPG image templates.", true);
      return;
    }
    eraserActive = enabled;
    if (magicEraserToggleBtn) {
      magicEraserToggleBtn.classList.toggle("btn-active-tool", enabled);
    }
    if (magicEraserBar) {
      magicEraserBar.classList.toggle("hidden", !enabled && !activeTemplate.is_cleaned);
    }
    if (eraserCanvas) {
      eraserCanvas.classList.toggle("hidden", !enabled);
      if (enabled) {
        initEraserCanvasSize();
      }
    }
  }

  if (magicEraserToggleBtn) {
    magicEraserToggleBtn.addEventListener("click", () => {
      clearFeedback();
      setEraserMode(!eraserActive);
    });
  }

  if (eraserBrushSize && eraserBrushLabel) {
    eraserBrushSize.addEventListener("input", () => {
      eraserBrushLabel.textContent = `${eraserBrushSize.value}px`;
    });
  }

  let painting = false;
  let lastPt = null;

  function canvasPointFromEvent(e) {
    const rect = eraserCanvas.getBoundingClientRect();
    return {
      x: ((e.clientX - rect.left) / rect.width) * eraserCanvas.width,
      y: ((e.clientY - rect.top) / rect.height) * eraserCanvas.height,
    };
  }

  function drawStrokeSegment(ctx, fromPt, toPt, radiusPx) {
    ctx.save();
    ctx.strokeStyle = "rgba(239, 68, 68, 0.55)";
    ctx.fillStyle = "rgba(239, 68, 68, 0.55)";
    ctx.lineCap = "round";
    ctx.lineJoin = "round";
    ctx.lineWidth = radiusPx;
    ctx.beginPath();
    ctx.moveTo(fromPt.x, fromPt.y);
    ctx.lineTo(toPt.x, toPt.y);
    ctx.stroke();
    ctx.restore();
  }

  if (eraserCanvas) {
    eraserCanvas.addEventListener("pointerdown", (e) => {
      if (!eraserActive) return;
      e.preventDefault();
      eraserUndoStack.push(eraserCanvas.toDataURL("image/png"));
      if (eraserUndoStack.length > 30) eraserUndoStack.shift();
      eraserRedoStack.length = 0;
      updateEraserHistoryButtons();

      painting = true;
      lastPt = canvasPointFromEvent(e);
      const ctx = eraserCanvas.getContext("2d");
      drawStrokeSegment(ctx, lastPt, lastPt, Number(eraserBrushSize.value) || 28);
    });

    eraserCanvas.addEventListener("pointermove", (e) => {
      if (!painting || !eraserActive) return;
      const pt = canvasPointFromEvent(e);
      const ctx = eraserCanvas.getContext("2d");
      drawStrokeSegment(ctx, lastPt, pt, Number(eraserBrushSize.value) || 28);
      lastPt = pt;
    });

    window.addEventListener("pointerup", () => {
      painting = false;
      lastPt = null;
    });
  }

  function restoreCanvasFromDataUrl(dataUrl) {
    const img = new Image();
    img.onload = () => {
      clearEraserCanvas();
      eraserCanvas.getContext("2d").drawImage(img, 0, 0, eraserCanvas.width, eraserCanvas.height);
    };
    img.src = dataUrl;
  }

  if (eraserUndoBtn) {
    eraserUndoBtn.addEventListener("click", () => {
      if (eraserUndoStack.length === 0) return;
      eraserRedoStack.push(eraserCanvas.toDataURL("image/png"));
      restoreCanvasFromDataUrl(eraserUndoStack.pop());
      updateEraserHistoryButtons();
    });
  }

  if (eraserRedoBtn) {
    eraserRedoBtn.addEventListener("click", () => {
      if (eraserRedoStack.length === 0) return;
      eraserUndoStack.push(eraserCanvas.toDataURL("image/png"));
      restoreCanvasFromDataUrl(eraserRedoStack.pop());
      updateEraserHistoryButtons();
    });
  }

  if (eraserClearBtn) {
    eraserClearBtn.addEventListener("click", () => {
      if (!eraserCanvas) return;
      eraserUndoStack.push(eraserCanvas.toDataURL("image/png"));
      eraserRedoStack.length = 0;
      clearEraserCanvas();
      updateEraserHistoryButtons();
    });
  }

  if (eraserApplyBtn) {
    eraserApplyBtn.addEventListener("click", async () => {
      if (!eraserCanvas || !activeTemplate) return;
      clearFeedback();
      eraserApplyBtn.disabled = true;
      eraserApplyBtn.textContent = "Reconstructing...";
      try {
        const resp = await fetch("/admin/api/templates/eraser/apply", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
          },
          body: JSON.stringify({ mask_data_url: eraserCanvas.toDataURL("image/png") }),
        });
        const data = await resp.json();
        if (!resp.ok) {
          showFeedback(data.error || "Failed to apply Magic Eraser.", true);
          return;
        }
        activeTemplate.is_cleaned = true;
        previewingOriginal = false;
        clearEraserCanvas();
        eraserUndoStack.length = 0;
        eraserRedoStack.length = 0;
        updateEraserHistoryButtons();
        setEraserMode(false);
        renderTemplateBackground();
        showFeedback("Magic Eraser applied. Cleaned template saved (original preserved).");
      } catch {
        showFeedback("Unable to apply Magic Eraser.", true);
      } finally {
        eraserApplyBtn.disabled = false;
        eraserApplyBtn.textContent = "Apply Eraser";
      }
    });
  }

  if (eraserToggleVersionBtn) {
    eraserToggleVersionBtn.addEventListener("click", () => {
      previewingOriginal = !previewingOriginal;
      renderTemplateBackground();
    });
  }

  if (eraserRestoreOriginalBtn) {
    eraserRestoreOriginalBtn.addEventListener("click", async () => {
      if (!window.confirm("Restore the original uploaded template?")) return;
      clearFeedback();
      const resp = await fetch("/admin/api/templates/eraser/restore", {
        method: "POST",
        headers: { "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN },
      });
      const data = await resp.json();
      if (resp.ok) {
        activeTemplate.is_cleaned = false;
        previewingOriginal = false;
        renderTemplateBackground();
        showFeedback("Original uploaded template restored.");
      } else {
        showFeedback(data.error || "Failed to restore original template.", true);
      }
    });
  }

  // Pointer Drag & Resize directly on the certificate canvas
  let dragState = null;

  if (elementsLayer) {
    elementsLayer.addEventListener("pointerdown", (e) => {
      const box = e.target.closest(".editor-el");
      if (!box || !activeTemplate) return;
      e.preventDefault();

      selectedId = box.dataset.elId;
      const el = getSelected();
      if (!el) return;

      const handle = e.target.dataset.handle || null;
      const rect = previewStage.getBoundingClientRect();
      pushHistory();

      dragState = {
        mode: handle ? "resize" : "move",
        handle,
        startX: e.clientX,
        startY: e.clientY,
        stageW: rect.width,
        stageH: rect.height,
        orig: { nx: el.nx, ny: el.ny, nw: el.nw, nh: el.nh },
      };
      renderElements();
    });
  }

  window.addEventListener("pointermove", (e) => {
    if (!dragState || !activeTemplate) return;
    const el = getSelected();
    if (!el) return;

    const dx = (e.clientX - dragState.startX) / dragState.stageW;
    const dy = (e.clientY - dragState.startY) / dragState.stageH;
    const o = dragState.orig;

    if (dragState.mode === "move") {
      let nx = Math.min(1 - o.nw, Math.max(0, o.nx + dx));
      let ny = Math.min(1 - o.nh, Math.max(0, o.ny + dy));

      // Center alignment snap guides
      const showGuides = toggleGuides && toggleGuides.checked;
      const centerX = nx + o.nw / 2;
      const centerY = ny + o.nh / 2;
      if (showGuides && Math.abs(centerX - 0.5) < 0.012) {
        nx = 0.5 - o.nw / 2;
        guideV.classList.remove("hidden");
      } else {
        guideV.classList.add("hidden");
      }
      if (showGuides && Math.abs(centerY - 0.5) < 0.012) {
        ny = 0.5 - o.nh / 2;
        guideH.classList.remove("hidden");
      } else {
        guideH.classList.add("hidden");
      }

      el.nx = Number(nx.toFixed(5));
      el.ny = Number(ny.toFixed(5));
    } else {
      let { nx, ny, nw, nh } = o;
      const h = dragState.handle;
      if (h.includes("e")) nw = Math.max(0.04, Math.min(1 - nx, o.nw + dx));
      if (h.includes("s")) nh = Math.max(0.03, Math.min(1 - ny, o.nh + dy));
      if (h.includes("w")) {
        const newX = Math.max(0, Math.min(o.nx + o.nw - 0.04, o.nx + dx));
        nw = o.nw + (o.nx - newX);
        nx = newX;
      }
      if (h.includes("n")) {
        const newY = Math.max(0, Math.min(o.ny + o.nh - 0.03, o.ny + dy));
        nh = o.nh + (o.ny - newY);
        ny = newY;
      }

      // Preserve square aspect ratio for QR Code
      if (el.type === "qr_code") {
        const pageW = Number(activeTemplate.page_width_pt) || 842;
        const pageH = Number(activeTemplate.page_height_pt) || 595;
        const sidePt = Math.max(24, Math.min(nw * pageW, nh * pageH));
        nw = sidePt / pageW;
        nh = sidePt / pageH;
      }

      el.nx = Number(nx.toFixed(5));
      el.ny = Number(ny.toFixed(5));
      el.nw = Number(nw.toFixed(5));
      el.nh = Number(nh.toFixed(5));
    }

    renderElements();
  });

  window.addEventListener("pointerup", () => {
    if (dragState) {
      dragState = null;
      guideV.classList.add("hidden");
      guideH.classList.add("hidden");
    }
  });

  // Property panel numeric & formatting bindings
  function bindPropInput(inputEl, handler) {
    if (!inputEl) return;
    inputEl.addEventListener("input", () => {
      const el = getSelected();
      if (!el || !activeTemplate) return;
      handler(el);
      renderElements();
    });
  }

  bindPropInput(propX, (el) => {
    const pageW = Number(activeTemplate.page_width_pt) || 842;
    el.nx = Math.min(0.98, Math.max(0, (Number(propX.value) || 0) / pageW));
  });
  bindPropInput(propY, (el) => {
    const pageH = Number(activeTemplate.page_height_pt) || 595;
    el.ny = Math.min(0.98, Math.max(0, (Number(propY.value) || 0) / pageH));
  });
  bindPropInput(propW, (el) => {
    const pageW = Number(activeTemplate.page_width_pt) || 842;
    const pageH = Number(activeTemplate.page_height_pt) || 595;
    const wPt = Math.max(16, Number(propW.value) || 40);
    el.nw = Math.min(1, wPt / pageW);
    if (el.type === "qr_code") el.nh = Math.min(1, wPt / pageH);
  });
  bindPropInput(propH, (el) => {
    const pageW = Number(activeTemplate.page_width_pt) || 842;
    const pageH = Number(activeTemplate.page_height_pt) || 595;
    const hPt = Math.max(14, Number(propH.value) || 20);
    el.nh = Math.min(1, hPt / pageH);
    if (el.type === "qr_code") el.nw = Math.min(1, hPt / pageW);
  });
  bindPropInput(propTextTemplate, (el) => {
    el.text_template = propTextTemplate.value;
  });
  bindPropInput(propFont, (el) => {
    el.font_family = propFont.value;
  });
  bindPropInput(propSize, (el) => {
    el.font_size = Math.min(120, Math.max(6, Number(propSize.value) || 24));
  });
  bindPropInput(propWeight, (el) => {
    el.font_weight = propWeight.value;
  });
  bindPropInput(propColor, (el) => {
    el.font_color = propColor.value;
  });
  bindPropInput(propAlign, (el) => {
    el.text_align = propAlign.value;
  });
  bindPropInput(propShrink, (el) => {
    el.auto_shrink = propShrink.checked;
  });
  bindPropInput(propBgMode, (el) => {
    el.bg_mode = propBgMode.value;
    if (el.bg_mode === "custom" && !el.bg_color) {
      el.bg_color = propBgColor ? propBgColor.value : "#DCEEFF";
    }
  });
  bindPropInput(propBgColor, (el) => {
    el.bg_mode = "custom";
    el.bg_color = propBgColor.value;
    if (propBgMode) propBgMode.value = "custom";
    if (propBgHex) propBgHex.value = propBgColor.value.toUpperCase();
  });
  if (propBgHex) {
    propBgHex.addEventListener("input", () => {
      const el = getSelected();
      if (!el) return;
      const val = propBgHex.value.trim();
      if (/^#[0-9A-Fa-f]{6}$/.test(val)) {
        el.bg_mode = "custom";
        el.bg_color = val.toUpperCase();
        if (propBgMode) propBgMode.value = "custom";
        if (propBgColor) propBgColor.value = el.bg_color;
        renderElements();
      }
    });
  }
  bindPropInput(propBgOpacity, (el) => {
    el.bg_opacity = Math.min(1, Math.max(0, Number(propBgOpacity.value)));
    if (propBgOpacityVal) propBgOpacityVal.textContent = `${Math.round(el.bg_opacity * 100)}%`;
  });
  bindPropInput(propBgRadius, (el) => {
    el.bg_radius = Math.min(40, Math.max(0, Number(propBgRadius.value) || 0));
  });
  bindPropInput(propBgPadding, (el) => {
    el.bg_padding = Math.min(30, Math.max(0, Number(propBgPadding.value) || 0));
  });
  bindPropInput(propBgWidth, (el) => {
    el.bg_width = propBgWidth.value ? Math.max(1, Number(propBgWidth.value)) : null;
  });
  bindPropInput(propBgHeight, (el) => {
    el.bg_height = propBgHeight.value ? Math.max(1, Number(propBgHeight.value)) : null;
  });
  bindPropInput(propBgHAlign, (el) => {
    el.bg_h_align = propBgHAlign.value;
  });
  bindPropInput(propBgVAlign, (el) => {
    el.bg_v_align = propBgVAlign.value;
  });
  if (propBgTransparentBtn) {
    propBgTransparentBtn.addEventListener("click", () => {
      const el = getSelected();
      if (!el) return;
      pushHistory();
      el.bg_mode = "transparent";
      renderElements();
    });
  }
  if (propBgResetBtn) {
    propBgResetBtn.addEventListener("click", () => {
      const el = getSelected();
      if (!el) return;
      pushHistory();
      el.bg_mode = "default";
      el.bg_color = "#FFFFFF";
      el.bg_opacity = 1;
      el.bg_radius = 0;
      el.bg_padding = 0;
      el.bg_width = null;
      el.bg_height = null;
      el.bg_h_align = "center";
      el.bg_v_align = "middle";
      renderElements();
    });
  }
  if (tplSampleName) {
    tplSampleName.addEventListener("input", renderElements);
  }

  // Toolbar Actions
  if (undoBtn) {
    undoBtn.addEventListener("click", () => {
      if (undoStack.length === 0) return;
      redoStack.push(JSON.stringify(elements));
      elements = JSON.parse(undoStack.pop());
      if (!getSelected() && elements.length > 0) selectedId = elements[0].id;
      updateHistoryButtons();
      renderElements();
    });
  }

  if (redoBtn) {
    redoBtn.addEventListener("click", () => {
      if (redoStack.length === 0) return;
      undoStack.push(JSON.stringify(elements));
      elements = JSON.parse(redoStack.pop());
      if (!getSelected() && elements.length > 0) selectedId = elements[0].id;
      updateHistoryButtons();
      renderElements();
    });
  }

  if (resetElBtn) {
    resetElBtn.addEventListener("click", () => {
      const el = getSelected();
      if (!el) return;
      pushHistory();
      el.nx = 0.2;
      el.ny = 0.42;
      if (el.type === "qr_code") {
        el.nw = 0.1;
        el.nh = 0.14;
      } else {
        el.nw = 0.6;
        el.nh = 0.08;
      }
      renderElements();
    });
  }

  if (deleteElBtn) {
    deleteElBtn.addEventListener("click", () => {
      if (!selectedId) return;
      pushHistory();
      elements = elements.filter((e) => e.id !== selectedId);
      selectedId = elements.length > 0 ? elements[0].id : null;
      renderElements();
    });
  }

  if (addElBtn) {
    addElBtn.addEventListener("click", () => {
      if (!activeTemplate) return;
      const type = addElementType.value;
      pushHistory();
      const id = `el_${type}_${Date.now()}`;
      const newEl =
        type === "qr_code"
          ? { id, type, label: "QR Code", nx: 0.82, ny: 0.78, nw: 0.1, nh: 0.14 }
          : {
              id,
              type,
              label: addElementType.options[addElementType.selectedIndex].text,
              nx: 0.25,
              ny: 0.55,
              nw: 0.5,
              nh: 0.07,
              font_family: "Helvetica",
              font_weight: type === "participant_name" ? "bold" : "normal",
              font_size: type === "participant_name" ? 28 : 14,
              font_color: "#0F2942",
              text_align: "center",
              auto_shrink: true,
              ...(type === "custom_text" ? { text_template: "{{category}}" } : {}),
            };
      elements.push(newEl);
      selectedId = id;
      renderElements();
    });
  }

  function applyZoom() {
    if (canvasZoomWrap) {
      canvasZoomWrap.style.width = `${Math.round(zoomLevel * 100)}%`;
    }
    if (zoomLabel) zoomLabel.textContent = `${Math.round(zoomLevel * 100)}%`;
    if (eraserActive && eraserCanvas) {
      const snapshot = eraserCanvas.toDataURL("image/png");
      initEraserCanvasSize();
      restoreCanvasFromDataUrl(snapshot);
    }
    renderElements();
  }

  if (zoomInBtn) {
    zoomInBtn.addEventListener("click", () => {
      zoomLevel = Math.min(1.6, Number((zoomLevel + 0.15).toFixed(2)));
      applyZoom();
    });
  }
  if (zoomOutBtn) {
    zoomOutBtn.addEventListener("click", () => {
      zoomLevel = Math.max(0.6, Number((zoomLevel - 0.15).toFixed(2)));
      applyZoom();
    });
  }
  if (toggleGrid && editorGrid) {
    toggleGrid.addEventListener("change", () => {
      editorGrid.classList.toggle("hidden", !toggleGrid.checked);
    });
  }

  if (restoreLayoutBtn) {
    restoreLayoutBtn.addEventListener("click", async () => {
      clearFeedback();
      const resp = await fetch("/admin/api/templates/layout");
      const data = await resp.json();
      if (resp.ok && data.template && Array.isArray(data.template.elements)) {
        pushHistory();
        elements = JSON.parse(JSON.stringify(data.template.elements));
        selectedId = elements.length > 0 ? elements[0].id : null;
        renderElements();
        showFeedback("Restored saved certificate layout.");
      }
    });
  }

  if (savePlacementBtn) {
    savePlacementBtn.addEventListener("click", async () => {
      clearFeedback();
      savePlacementBtn.disabled = true;
      try {
        const resp = await fetch("/admin/api/templates/placement", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
          },
          body: JSON.stringify({ elements }),
        });
        const data = await resp.json();
        if (resp.ok) {
          showFeedback("Interactive certificate layout saved. Bulk generation will use these exact coordinates.");
        } else {
          showFeedback(data.error || "Failed to save layout.", true);
        }
      } finally {
        savePlacementBtn.disabled = false;
      }
    });
  }

  window.addEventListener("resize", () => {
    if (templateUploaded && activeTemplate) {
      renderElements();
    }
  });
  if (templateUploaded && activeTemplate) {
    renderTemplateBackground();
  }

  if (tplUploadBtn) {
    tplUploadBtn.addEventListener("click", async () => {
      clearFeedback();
      if (!tplFileInput.files || tplFileInput.files.length === 0) {
        if (!templateUploaded) setEditorVisible(false);
        showFeedback("Please select a PDF, PNG, or JPG certificate template first.", true);
        return;
      }

      const fd = new FormData();
      fd.append("template_file", tplFileInput.files[0]);
      tplUploadBtn.disabled = true;
      tplUploadBtn.textContent = "Uploading...";

      try {
        const resp = await fetch("/admin/api/templates/upload", {
          method: "POST",
          headers: { "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN },
          body: fd,
        });
        const contentType = resp.headers.get("content-type") || "";
        const data = contentType.includes("application/json")
          ? await resp.json()
          : { error: `Upload failed with server status HTTP ${resp.status}. Please refresh and try again.` };

        if (!resp.ok || !data.template) {
          if (!templateUploaded) setEditorVisible(false);
          showFeedback(data.error || "Template upload failed.", true);
          return;
        }

        templateUploaded = true;
        activeTemplate = data.template;
        elements = JSON.parse(JSON.stringify(activeTemplate.elements || []));
        selectedId = elements.length > 0 ? elements[0].id : null;
        undoStack.length = 0;
        redoStack.length = 0;
        updateHistoryButtons();
        previewingOriginal = false;
        setEraserMode(false);

        tplStatusPill.textContent = activeTemplate.name;
        tplStatusPill.className = "status-pill status-valid";
        setEditorVisible(true);
        renderTemplateBackground();
        showFeedback("Template uploaded. Drag, resize, and format elements on the certificate, then click Save Layout.");
      } catch {
        if (!templateUploaded) setEditorVisible(false);
        showFeedback("Unable to upload certificate template.", true);
      } finally {
        tplUploadBtn.disabled = false;
        tplUploadBtn.textContent = "Upload Template (PDF / PNG / JPG)";
      }
    });
  }

  // ==========================================================
  // STEP 2–4: PARTICIPANT UPLOAD, VALIDATION & BULK GENERATION
  // ==========================================================
  const fileInput = document.getElementById("participant-file-input");
  const uploadBtn = document.getElementById("upload-file-btn");
  const fileNameLabel = document.getElementById("selected-file-name");

  const uploadSummary = document.getElementById("upload-summary");
  const countTotalEl = document.getElementById("count-total");
  const countValidEl = document.getElementById("count-valid");
  const countInvalidEl = document.getElementById("count-invalid");

  const previewSection = document.getElementById("preview-section");
  const previewTbody = document.getElementById("preview-tbody");
  const generateBtn = document.getElementById("generate-batch-btn");

  const resultsSection = document.getElementById("results-section");
  const statusTextEl = document.getElementById("gen-status-text");
  const progressBar = document.getElementById("gen-progress-bar");
  const progressText = document.getElementById("gen-progress-text");
  const remainingCountEl = document.getElementById("gen-remaining-count");
  const successCountEl = document.getElementById("gen-success-count");
  const failCountEl = document.getElementById("gen-fail-count");
  const generatedTbody = document.getElementById("generated-tbody");
  const downloadZipBtn = document.getElementById("download-zip-btn");
  const retryFailedBtn = document.getElementById("retry-failed-btn");

  let activeJobId = null;

  let uploadedRecords = [];
  let existingEmails = new Set();

  function revalidateRecords() {
    const emailCounts = {};
    const nameCounts = {};

    uploadedRecords.forEach((rec) => {
      const email = rec.participant_email.trim().toLowerCase();
      const name = rec.participant_name.trim().toLowerCase();
      if (email) emailCounts[email] = (emailCounts[email] || 0) + 1;
      if (name) nameCounts[name] = (nameCounts[name] || 0) + 1;
    });

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    let validCount = 0;
    let invalidCount = 0;

    uploadedRecords.forEach((rec) => {
      const errors = [];
      const name = rec.participant_name.trim();
      const email = rec.participant_email.trim().toLowerCase();
      const certType = rec.certificate_type.trim();

      if (name.length < 2) errors.push("Missing or short participant name");
      if (!emailRegex.test(email)) errors.push("Invalid or missing email");
      if (!certType) errors.push("Missing certificate type");
      if (email && emailCounts[email] > 1) errors.push("Duplicate email in file");
      if (name && nameCounts[name] > 1) errors.push("Duplicate participant name in file");
      if (email && existingEmails.has(email)) errors.push("Email already issued in database");

      rec.errors = errors;
      rec.is_valid = errors.length === 0;
      if (rec.is_valid) validCount += 1;
      else invalidCount += 1;
    });

    countTotalEl.textContent = uploadedRecords.length;
    countValidEl.textContent = validCount;
    countInvalidEl.textContent = invalidCount;

    generateBtn.disabled = uploadedRecords.length === 0 || invalidCount > 0;
  }

  function renderPreviewTable() {
    revalidateRecords();
    previewTbody.innerHTML = "";

    uploadedRecords.forEach((rec, idx) => {
      const tr = document.createElement("tr");
      if (!rec.is_valid) tr.classList.add("row-invalid");

      tr.innerHTML = `
        <td>${idx + 1}</td>
        <td><input type="text" class="cell-input" data-field="participant_name" /></td>
        <td><input type="email" class="cell-input" data-field="participant_email" /></td>
        <td><input type="text" class="cell-input" data-field="certificate_type" /></td>
        <td class="validation-cell"></td>
        <td><button type="button" class="btn btn-outline btn-xs remove-row-btn">Remove</button></td>
      `;

      const inputs = tr.querySelectorAll(".cell-input");
      inputs[0].value = rec.participant_name;
      inputs[1].value = rec.participant_email;
      inputs[2].value = rec.certificate_type;

      inputs.forEach((inp) => {
        inp.addEventListener("input", () => {
          rec[inp.dataset.field] = inp.value;
          revalidateRecords();
          const vCell = tr.querySelector(".validation-cell");
          if (rec.is_valid) {
            tr.classList.remove("row-invalid");
            vCell.innerHTML = `<span class="valid-text">Valid</span>`;
          } else {
            tr.classList.add("row-invalid");
            vCell.innerHTML = `<span class="error-text"></span>`;
            vCell.querySelector(".error-text").textContent = rec.errors.join("; ");
          }
        });
      });

      const vCell = tr.querySelector(".validation-cell");
      if (rec.is_valid) {
        vCell.innerHTML = `<span class="valid-text">Valid</span>`;
      } else {
        vCell.innerHTML = `<span class="error-text"></span>`;
        vCell.querySelector(".error-text").textContent = rec.errors.join("; ");
      }

      tr.querySelector(".remove-row-btn").addEventListener("click", () => {
        uploadedRecords.splice(idx, 1);
        renderPreviewTable();
      });

      previewTbody.appendChild(tr);
    });
  }

  if (fileInput) {
    fileInput.addEventListener("change", () => {
      if (fileInput.files.length > 0) {
        fileNameLabel.textContent = `Selected: ${fileInput.files[0].name}`;
      }
    });
  }

  if (uploadBtn) {
    uploadBtn.addEventListener("click", async () => {
      clearFeedback();
      if (!fileInput.files || fileInput.files.length === 0) {
        showFeedback("Please select an Excel (.xlsx) or CSV (.csv) file first.", true);
        return;
      }

      const formData = new FormData();
      formData.append("file", fileInput.files[0]);

      uploadBtn.disabled = true;
      uploadBtn.textContent = "Validating...";

      try {
        const resp = await fetch("/admin/api/generate/upload", {
          method: "POST",
          headers: { "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN },
          body: formData,
        });
        const data = await resp.json();
        if (!resp.ok) {
          showFeedback(data.error || "Failed to parse uploaded file.", true);
          return;
        }

        uploadedRecords = data.records || [];
        existingEmails = new Set(data.existing_emails || []);

        uploadSummary.classList.remove("hidden");
        previewSection.classList.remove("hidden");
        renderPreviewTable();

        if (data.invalid_count > 0) {
          showFeedback(
            `Uploaded ${data.total_count} records: ${data.invalid_count} invalid record(s) found. Please fix or remove them before generating.`,
            true
          );
        } else {
          showFeedback(`Uploaded ${data.total_count} valid records. Ready to generate certificates.`);
        }
      } catch {
        showFeedback("Unable to upload file. Please try again.", true);
      } finally {
        uploadBtn.disabled = false;
        uploadBtn.textContent = "Upload Excel or CSV";
      }
    });
  }

  async function runPersistentJob(jobId, generatedIds) {
    activeJobId = jobId;
    let remaining = 1;
    while (remaining > 0) {
      const procResp = await fetch(`/admin/api/generate/jobs/${encodeURIComponent(jobId)}/process`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
        },
        body: JSON.stringify({ chunk_size: 25 }),
      });
      const ct = procResp.headers.get("content-type") || "";
      const data = ct.includes("application/json")
        ? await procResp.json()
        : { error: `Server returned HTTP ${procResp.status}.` };

      if (!procResp.ok) {
        showFeedback(data.error || "Generation chunk failed.", true);
        break;
      }

      (data.new_certificates || []).forEach((cert) => {
        generatedIds.push(cert.certificate_id);
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td class="mono"></td>
          <td></td>
          <td></td>
          <td></td>
          <td>
            <a class="btn btn-outline btn-xs" target="_blank" rel="noopener">Download PDF</a>
            <a class="btn btn-outline btn-xs" target="_blank" rel="noopener">Verify URL</a>
          </td>
        `;
        const cells = tr.querySelectorAll("td");
        cells[0].textContent = cert.certificate_id;
        cells[1].textContent = cert.participant_name;
        cells[2].textContent = cert.participant_email;
        cells[3].textContent = cert.category;
        const links = tr.querySelectorAll("a");
        links[0].href = cert.download_url;
        links[1].href = cert.verify_url;
        generatedTbody.appendChild(tr);
      });

      remaining = data.remaining_count;
      const pct = data.progress_percent;
      progressBar.style.width = `${pct}%`;
      progressText.textContent = `${pct}%`;
      if (remainingCountEl) remainingCountEl.textContent = remaining;
      successCountEl.textContent = data.success_count;
      failCountEl.textContent = data.failed_count;
      if (statusTextEl) {
        statusTextEl.textContent =
          remaining > 0
            ? `Generating certificates: ${data.processed_count} / ${data.total_count}`
            : `Completed: ${data.success_count} / ${data.total_count} certificates generated`;
      }
      if (retryFailedBtn) {
        retryFailedBtn.classList.toggle("hidden", !(data.failed_count > 0 && remaining === 0));
      }
    }

    if (generatedIds.length > 0) {
      downloadZipBtn.href = `/admin/generate/download-zip?ids=${encodeURIComponent(
        generatedIds.join(",")
      )}`;
      downloadZipBtn.classList.remove("hidden");
    }
  }

  if (generateBtn) {
    generateBtn.addEventListener("click", async () => {
      clearFeedback();
      revalidateRecords();
      if (uploadedRecords.length === 0 || generateBtn.disabled) return;

      generateBtn.disabled = true;
      generateBtn.textContent = "Generating...";
      resultsSection.classList.remove("hidden");
      generatedTbody.innerHTML = "";
      downloadZipBtn.classList.add("hidden");
      if (retryFailedBtn) retryFailedBtn.classList.add("hidden");

      const total = uploadedRecords.length;
      const generatedIds = [];

      progressBar.style.width = "0%";
      progressText.textContent = "0%";
      if (remainingCountEl) remainingCountEl.textContent = total;
      successCountEl.textContent = "0";
      failCountEl.textContent = "0";
      if (statusTextEl) statusTextEl.textContent = `Generating certificates: 0 / ${total}`;

      try {
        const cleanRecords = uploadedRecords.map((r) => ({
          participant_name: r.participant_name.trim(),
          participant_email: r.participant_email.trim(),
          certificate_type: r.certificate_type.trim(),
        }));

        const jobResp = await fetch("/admin/api/generate/jobs", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN,
          },
          body: JSON.stringify({ records: cleanRecords }),
        });
        const jobData = await jobResp.json();
        if (!jobResp.ok) {
          showFeedback(jobData.error || "Unable to start generation job.", true);
          return;
        }

        await runPersistentJob(jobData.job_id, generatedIds);
        if (generatedIds.length > 0) {
          showFeedback(`Successfully generated ${generatedIds.length} digitally signed certificates.`);
        }
      } catch {
        showFeedback("An unexpected error occurred during certificate generation.", true);
      } finally {
        generateBtn.disabled = false;
        generateBtn.textContent = "Generate Certificates";
      }
    });
  }

  if (retryFailedBtn) {
    retryFailedBtn.addEventListener("click", async () => {
      if (!activeJobId) return;
      clearFeedback();
      retryFailedBtn.disabled = true;
      try {
        const resp = await fetch(`/admin/api/generate/jobs/${encodeURIComponent(activeJobId)}/retry`, {
          method: "POST",
          headers: { "X-CSRF-Token": window.CERTITRUST_CSRF_TOKEN },
        });
        const data = await resp.json();
        if (!resp.ok) {
          showFeedback(data.error || "Unable to retry failed records.", true);
          return;
        }
        const extraIds = [];
        await runPersistentJob(data.retry_job_id, extraIds);
        showFeedback(`Retry completed: ${extraIds.length} certificate(s) generated.`);
      } finally {
        retryFailedBtn.disabled = false;
      }
    });
  }
});
