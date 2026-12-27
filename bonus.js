const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ".split("");

$("b4-break-btn").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  const ciphertext = $("b4-ciphertext").value;
  if (!ciphertext.trim()) {
    showAlert(btn, "Paste ciphertext first.", true);
    return;
  }

  btn.disabled = true;
  setStatus("b4-status-badge", false, "Running...");
  try {
    const data = await apiPost("/api/bonus/break", { ciphertext, restarts: 12 });
    $("b4-recovered-pt").value = data.recoveredPlaintext;
    $("b4-final-meta").textContent = `Score: ${data.finalScore.toFixed(2)} | Time: ${data.elapsedMs.toFixed(1)} ms`;

    const pairs = ALPHABET.map((ch) => `${ch} → ${data.cipherToPlainMap[ch] || ch}`);
    const rows = [];
    for (let i = 0; i < pairs.length; i += 7) rows.push(pairs.slice(i, i + 7).join("  |  "));
    $("b4-key-mapping").textContent = rows.join("\n");

    setStatus("b4-status-badge", true, "Done");
    if (data.warning) showAlert(btn, data.warning, true);
  } catch (err) {
    setStatus("b4-status-badge", false, "Error");
    showAlert(btn, err.message, true);
  } finally {
    btn.disabled = false;
  }
});
