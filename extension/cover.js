(() => {
  const attribute = "data-browser-lock-view";
  let request = 0, allowed = false;
  function reflect() {
    if (!document.documentElement) return;
    if (allowed) document.documentElement.setAttribute(attribute, "open");
    else document.documentElement.removeAttribute(attribute);
  }
  function cover() {
    request++;
    allowed = false;
    reflect();
  }
  async function refresh() {
    const version = ++request;
    try {
      const result = await chrome.runtime.sendMessage({type:"access"});
      if (request === version) { allowed = result?.unlocked === true; reflect(); }
    } catch { if (request === version) cover(); }
  }
  // At document_start Chrome may invoke this before the root element exists.
  const rootChanges = new MutationObserver(reflect);
  rootChanges.observe(document, {childList:true});
  chrome.runtime.onMessage.addListener((message, sender) => {
    if (sender.id !== chrome.runtime.id) return;
    if (message.notice === "cover") cover();
    if (message.notice === "check-access") refresh();
  });
  window.addEventListener("pagehide", cover);
  window.addEventListener("pageshow", refresh);
  refresh();
})();
