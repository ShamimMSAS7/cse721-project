$("b1-gen-key").addEventListener("click", async (e) => {
  try {
    const k = await apiPost("/api/task1/generate-key");
    $("b1-key-box").textContent = `AES-128: ${k.aesKeyHex}\nDES-56:  ${k.desKeyHex}`;
    setStatus("b1-key-status", true, "Active");
    showAlert(e.currentTarget, "Keys generated.");
  } catch (err) {
    showAlert(e.currentTarget, err.message, true);
  }
});

$("b1-random-text").addEventListener("click", async (e) => {
  try {
    $("b1-plaintext").value = (await apiGet("/api/random-text?type=random&length=48")).text;
  } catch (err) {
    showAlert(e.currentTarget, err.message, true);
  }
});

$("b1-compare").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  try {
    const data = await apiPost("/api/task1/compare", { plaintext: $("b1-plaintext").value });
    const o = data.original;
    $("b1-aes-ct").value = o.aesCiphertextHex;
    $("b1-aes-pt").value = o.aesDecrypted;
    $("b1-des-ct").value = o.desCiphertextHex;
    $("b1-des-pt").value = o.desDecrypted;

    document.querySelector("#b1-orig-table tbody").innerHTML = `
      <tr><td>AES-128</td><td>${formatSize(o.sizeBytes)}</td><td>${formatSize(o.aesPaddedSizeBytes)}</td><td>${o.aesEncMs.toFixed(4)}</td><td>${o.aesDecMs.toFixed(4)}</td><td>${o.aesTotalMs.toFixed(4)}</td></tr>
      <tr><td>DES-56</td><td>${formatSize(o.sizeBytes)}</td><td>${formatSize(o.desPaddedSizeBytes)}</td><td>${o.desEncMs.toFixed(4)}</td><td>${o.desDecMs.toFixed(4)}</td><td>${o.desTotalMs.toFixed(4)}</td></tr>
    `;
    showAlert(btn, `Done (avg of ${data.runs} runs).`);
  } catch (err) {
    showAlert(btn, err.message, true);
  }
});

for (const [algo, prefix] of [["AES", "aes"], ["DES", "des"]]) {
  $(`b1-${prefix}-encrypt-btn`).addEventListener("click", async (e) => {
    try {
      const res = await apiPost("/api/task1/encrypt", { algorithm: algo, plaintext: $(`b1-${prefix}-pt`).value });
      $(`b1-${prefix}-ct`).value = res.ciphertextHex;
    } catch (err) {
      showAlert(e.currentTarget, err.message, true);
    }
  });
  $(`b1-${prefix}-decrypt-btn`).addEventListener("click", async (e) => {
    try {
      const res = await apiPost("/api/task1/decrypt", { algorithm: algo, ciphertextHex: $(`b1-${prefix}-ct`).value });
      $(`b1-${prefix}-pt`).value = res.plaintext;
    } catch (err) {
      showAlert(e.currentTarget, err.message, true);
    }
  });
}

async function runB1Table2(plaintext, btn) {
  try {
    const data = await apiPost("/api/task1/compare-random", plaintext !== null ? { plaintext } : {});
    $("b1-table2-text").value = data.randomText;
    document.querySelector("#b1-scaled-table tbody").innerHTML = data.results
      .map((r) => `<tr><td>${formatSize(r.sizeBytes)}</td><td>${r.aesEncMs.toFixed(4)}</td><td>${r.aesDecMs.toFixed(4)}</td><td>${r.aesTotalMs.toFixed(4)}</td><td>${r.desEncMs.toFixed(4)}</td><td>${r.desDecMs.toFixed(4)}</td><td>${r.desTotalMs.toFixed(4)}</td></tr>`)
      .join("");
    showAlert(btn, `Table 2 done (${data.runs} runs).`);
  } catch (err) {
    showAlert(btn, err.message, true);
  }
}

$("b1-run-manual-bench").addEventListener("click", (e) => runB1Table2($("b1-table2-text").value, e.currentTarget));
$("b1-run-random-bench").addEventListener("click", (e) => runB1Table2(null, e.currentTarget));
