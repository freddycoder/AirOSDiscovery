globalThis.downloadText = (filename, text, mime) => {
  const blob = new Blob([text], { type: (mime || "application/json") + ";charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
};

globalThis.copyText = async (text) => {
  // navigator.clipboard exige un contexte sécurisé ; en HTTP sur la boucle locale les
  // navigateurs l'accordent, mais on garde un repli pour les cas où il est refusé.
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const area = document.createElement("textarea");
    area.value = text;
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand("copy");
    area.remove();
    return ok;
  }
};
