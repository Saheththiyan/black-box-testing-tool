// The only script in the app. It runs only on the page that shows a new token.
const button = document.querySelector("#copy"), token = document.querySelector("#token");
button.hidden = false;
button.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(token.textContent);
    button.textContent = "Copied";
  } catch {
    getSelection().selectAllChildren(token);
    button.textContent = "Press Ctrl+C to copy";
  }
});
