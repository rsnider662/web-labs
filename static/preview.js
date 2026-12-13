"use strict";
const preview = document.querySelector("#preview");
function updatePreview() {
  let value;
  try {
    value = decodeURIComponent(location.hash.slice(1));
  } catch {
    value = "Некорректное кодирование фрагмента URL";
  }
  preview.textContent = value;
}
window.addEventListener("hashchange", updatePreview);
updatePreview();
