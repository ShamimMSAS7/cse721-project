const B3_MODES = ["ECB", "CBC", "OFB"];
const b3Rows = {};

// Build the 3 mode cards dynamically to avoid repeated HTML
$("b3-modes-container").innerHTML = B3_MODES.map((m) => `
  <div class="card">
    <div class="card-head">
      <h3>AES-${m}</h3>
      <div>
        <span id="b3-leak-${m}" class="status-badge status-warn">Not Run</span>
        <span id="b3-verdict-${m}" class="status-badge status-warn">Pending</span>
      </div>
    </div>
    <div class="two-col">
      <div>
        <label for="b3-ct-${m}">Ciphertext (Hex)</label>
        <textarea id="b3-ct-${m}"></textarea>
        <label for="b3-pt-${m}">Plaintext</label>
        <textarea id="b3-pt-${m}" readonly></textarea>
      </div>
      <div>
        <label for="b3-mac-sent-${m}">Sent MAC (K2)</label>
        <input type="text" id="b3-mac-sent-${m}" />
        <label for="b3-mac-calc-${m}">Recomputed MAC</label>
        <input type="text" id="b3-mac-calc-${m}" readonly />
        <div class="btn-row">
          <button id="b3-flip-${m}" class="btn btn-danger">Flip 1 Bit</button>
          <button id="b3-verify-${m}" class="btn btn-secondary">Decrypt &amp; Verify</button>
        </div>
      </div>
    </div>
    <div id="b3-blocks-${m}" class="block-grid"></div>
  </div>
`).join("");

function renderBlocks(mode, blocksHex, dupCount) {
  const counts = {};
  blocksHex.forEach((h) => (counts[h] = (counts[h] || 0) + 1));
  const colors = ["#ef4444", "#f59e0b", "#a855f7", "#ec4899"];
  const map = {};
  let ci = 0;

  $(`b3-blocks-${mode}`).innerHTML = blocksHex
    .map((h, i) => {
      const dup = counts[h] > 1;
      if (dup && !map[h]) map[h] = colors[ci++ % colors.length];
      return `<div class="hex-block ${dup ? "duplicate" : ""}" style="${dup ? `border-color:${map[h]};color:${map[h]};` : ""}">B${i}: ${h}</div>`;
    })
    .join("");

  setBadge(`b3-leak-${mode}`, dupCount > 0 ? "status-fail" : "status-ok", dupCount > 0 ? `Leak: ${dupCount} dup` : "No Leaks");
}

function renderB3Table() {
  const rows = B3_MODES.map((m) => b3Rows[m]).filter(Boolean);
  document.querySelector("#b3-compare-table tbody").innerHTML = rows
    .map((r) => `
      <tr>
        <td>AES-${r.mode}</td><td>${r.encMs.toFixed(4)}</td><td>${r.decMs.toFixed(4)}</td><td>${r.macMs.toFixed(4)}</td><td>${r.totalMs.toFixed(4)}</td>
        <td>${escapeHtml(r.padding)}</td>
        <td>${r.duplicateCount}</td>
        <td>${r.macValid ? "VALID" : "INVALID"}</td>
        <td>${escapeHtml(r.security)}</td>
      </tr>`)
    .join("");
}

$("b3-gen-key").addEventListener("click", async (e) => {
  try {
    const k = await apiPost("/api/task3/generate-key");
    $("b3-key-box").textContent = `K1: ${k.keyHex}\nK2: ${k.macKeyHex}\nIV: ${k.ivHex}`;
    setStatus("b3-key-status", true, "Active");
    showAlert(e.currentTarget, "Keys generated.");
  } catch (err) {
    showAlert(e.currentTarget, err.message, true);
  }
});

$("b3-pattern-btn").addEventListener("click", async () => {
  $("b3-plaintext").value = (await apiGet("/api/random-text?type=pattern")).text;
});

$("b3-random-text").addEventListener("click", async () => {
  $("b3-plaintext").value = (await apiGet("/api/random-text?type=random&length=48")).text;
});

$("b3-run-all").addEventListener("click", async (e) => {
  try {
    const data = await apiPost("/api/task3/compare-all", { plaintext: $("b3-plaintext").value });
    data.modes.forEach((m) => {
      $(`b3-ct-${m.mode}`).value = m.ciphertextHex;
      $(`b3-pt-${m.mode}`).value = m.decryptedPlaintext;
      $(`b3-mac-sent-${m.mode}`).value = m.macHex;
      $(`b3-mac-calc-${m.mode}`).value = m.computedMacHex;
      renderBlocks(m.mode, m.blocksHex, m.duplicateCount);
      setBadge(`b3-verdict-${m.mode}`, m.macValid ? "status-ok" : "status-fail", m.macValid ? "MAC VALID" : "MAC INVALID");
      b3Rows[m.mode] = m;
    });
    renderB3Table();
    showAlert(e.currentTarget, `Done (${data.runs} runs).`);
  } catch (err) {
    showAlert(e.currentTarget, err.message, true);
  }
});

B3_MODES.forEach((mode) => {
  $(`b3-flip-${mode}`).addEventListener("click", async (e) => {
    try {
      const ct = $(`b3-ct-${mode}`).value.trim();
      if (!ct) throw new Error(`Run AES-${mode} first.`);
      $(`b3-ct-${mode}`).value = (await apiPost("/api/task3/flip-bit", { ciphertextHex: ct })).ciphertextHex;
      showAlert(e.currentTarget, `Flipped 1 bit in AES-${mode}. Click Decrypt & Verify.`, true);
    } catch (err) {
      showAlert(e.currentTarget, err.message, true);
    }
  });

  $(`b3-verify-${mode}`).addEventListener("click", async (e) => {
    try {
      const res = await apiPost("/api/task3/decrypt", {
        mode,
        ciphertextHex: $(`b3-ct-${mode}`).value,
        macHex: $(`b3-mac-sent-${mode}`).value,
      });
      $(`b3-pt-${mode}`).value = res.plaintext;
      $(`b3-mac-calc-${mode}`).value = res.computedMacHex;
      renderBlocks(mode, res.blocksHex, res.duplicateCount);
      setBadge(`b3-verdict-${mode}`, res.macValid ? "status-ok" : "status-fail", res.macValid ? "MAC VALID" : "MAC INVALID");
      if (b3Rows[mode]) {
        b3Rows[mode].macValid = res.macValid;
        b3Rows[mode].duplicateCount = res.duplicateCount;
        renderB3Table();
      }
      showAlert(e.currentTarget, res.error || (res.macValid ? "MAC valid." : "MAC mismatch (tampered)!"), !res.macValid || !!res.error);
    } catch (err) {
      showAlert(e.currentTarget, err.message, true);
    }
  });
});
