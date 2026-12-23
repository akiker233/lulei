const editor = document.querySelector("dialog[data-return]");
if (editor) {
  editor.showModal();
  editor.addEventListener("close", () => window.location.replace(editor.dataset.return));
}
