function renderB2Verification(traces, ns) {
  const mrHtml = traces
    .map((t) => {
      const tr = t.trace;
      const body = tr
        ? `<div class="mr-round"><strong>Step 1:</strong> n−1 = 2^${t.k} × ${escapeHtml(t.m)}</div>
           <div class="mr-round"><strong>Step 2:</strong> a = ${escapeHtml(tr.baseA)}</div>
           <div class="mr-round"><strong>Step 3:</strong> ${tr.bSteps.map((s) => `b${s.index}=${escapeHtml(s.value)} (${escapeHtml(s.note)})`).join(" → ")}</div>
           <div class="mr-round"><strong>Step 4:</strong> ${escapeHtml(tr.result)}</div>`
        : "";
      return `
        <div class="mr-card">
          <div class="card-head">
            <strong>${escapeHtml(t.label)} (${t.bits}-bit)</strong>
            <span class="status-badge ${t.isPrime ? "status-ok" : "status-fail"}">${escapeHtml(t.verdict)}</span>
          </div>
          <div class="mr-meta">candidate = ${escapeHtml(t.n)}</div>
          ${body}
        </div>`;
    })
    .join("");

  const nsHtml = `
    <div class="mr-card">
      <div class="card-head">
        <strong>ECC ${escapeHtml(ns.curve)} Non-Singularity Test</strong>
        <span class="status-badge ${ns.isNonSingular ? "status-ok" : "status-fail"}">${escapeHtml(ns.verdict)}</span>
      </div>
      <div class="mr-meta">y² ≡ x³ + ax + b (mod p) | 4a³ + 27b² ≢ 0 (mod p)</div>
      <div class="mr-round"><strong>p</strong> = ${escapeHtml(ns.p)}</div>
      <div class="mr-round"><strong>a</strong> = ${escapeHtml(ns.a)}</div>
      <div class="mr-round"><strong>b</strong> = ${escapeHtml(ns.b)}</div>
      <div class="mr-round"><strong>(4a³ + 27b²) mod p</strong> = ${escapeHtml(ns.value)} (${escapeHtml(ns.valueHex)})</div>
    </div>`;

  $("b2-mr-results").innerHTML = mrHtml + nsHtml;
}

$("b2-gen-keys").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  btn.disabled = true;
  try {
    const data = await apiPost("/api/task2/generate-keys");
    const r = data.rsa;
    const c = data.ecc;
    $("b2-key-box").textContent =
      `[RSA ${r.keySizeBits}-bit]\np = ${r.p}\nq = ${r.q}\nn = ${r.n}\ne = ${r.e}\nd = ${r.d}\n\n` +
      `[ECC ${c.curve}]\np  = ${c.p}\na  = ${c.a}\nb  = ${c.b}\nd  = ${c.privateD}\nQx = ${c.publicQx}\nQy = ${c.publicQy}`;
    setStatus("b2-key-status", true, "Active");
    renderB2Verification(data.allPrimeTraces, c.nonSingularity);
    showAlert(btn, "Key pairs generated.");
  } catch (err) {
    showAlert(btn, err.message, true);
  } finally {
    btn.disabled = false;
  }
});

$("b2-random-text").addEventListener("click", async (e) => {
  try {
    $("b2-plaintext").value = (await apiGet("/api/random-text?type=random&length=36")).text;
  } catch (err) {
    showAlert(e.currentTarget, err.message, true);
  }
});

$("b2-compare").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  btn.disabled = true;
  try {
    const data = await apiPost("/api/task2/compare", { plaintext: $("b2-plaintext").value });
    const { rsa: r, ecc: c } = data;
    $("b2-rsa-ct").value = r.ciphertext;
    $("b2-rsa-pt").value = r.decrypted;
    $("b2-ecc-ct").value = c.ciphertext;
    $("b2-ecc-pt").value = c.decrypted;

    const inSz = formatSize(data.inputBytes);
    document.querySelector("#b2-orig-table tbody").innerHTML = `
      <tr><td>RSA</td><td>${data.rsaKeySizeBits} bits</td><td>${inSz}</td><td>${formatSize(r.ciphertextBytes)}</td><td>${r.encMs.toFixed(4)}</td><td>${r.decMs.toFixed(4)}</td><td>${r.totalMs.toFixed(4)}</td></tr>
      <tr><td>ECC</td><td>${data.eccKeySizeBits} bits</td><td>${inSz}</td><td>${formatSize(c.ciphertextBytes)}</td><td>${c.encMs.toFixed(4)}</td><td>${c.decMs.toFixed(4)}</td><td>${c.totalMs.toFixed(4)}</td></tr>
    `;
    showAlert(btn, `Done (avg of ${data.runs} runs).`);
  } catch (err) {
    showAlert(btn, err.message, true);
  } finally {
    btn.disabled = false;
  }
});

for (const [algo, prefix] of [["RSA", "rsa"], ["ECC", "ecc"]]) {
  $(`b2-${prefix}-encrypt-btn`).addEventListener("click", async (e) => {
    try {
      const res = await apiPost("/api/task2/encrypt", { algorithm: algo, plaintext: $(`b2-${prefix}-pt`).value });
      $(`b2-${prefix}-ct`).value = res.ciphertext;
    } catch (err) {
      showAlert(e.currentTarget, err.message, true);
    }
  });
  $(`b2-${prefix}-decrypt-btn`).addEventListener("click", async (e) => {
    try {
      const res = await apiPost("/api/task2/decrypt", { algorithm: algo, ciphertext: $(`b2-${prefix}-ct`).value });
      $(`b2-${prefix}-pt`).value = res.plaintext;
    } catch (err) {
      showAlert(e.currentTarget, err.message, true);
    }
  });
}

async function runB2Table2(plaintext, btn) {
  btn.disabled = true;
  try {
    const data = await apiPost("/api/task2/compare-scaled", plaintext !== null ? { plaintext } : {});
    $("b2-table2-text").value = data.randomText;
    document.querySelector("#b2-scaled-table tbody").innerHTML = data.results
      .map((r) => `<tr><td>${formatSize(r.sizeBytes)}</td><td>${r.rsaEncMs.toFixed(4)}</td><td>${r.rsaDecMs.toFixed(4)}</td><td>${r.rsaTotalMs.toFixed(4)}</td><td>${r.eccEncMs.toFixed(4)}</td><td>${r.eccDecMs.toFixed(4)}</td><td>${r.eccTotalMs.toFixed(4)}</td></tr>`)
      .join("");
    showAlert(btn, `Table 2 done (${data.runs} runs).`);
  } catch (err) {
    showAlert(btn, err.message, true);
  } finally {
    btn.disabled = false;
  }
}

$("b2-run-manual-bench").addEventListener("click", (e) => runB2Table2($("b2-table2-text").value, e.currentTarget));
$("b2-run-random-bench").addEventListener("click", (e) => runB2Table2(null, e.currentTarget));
