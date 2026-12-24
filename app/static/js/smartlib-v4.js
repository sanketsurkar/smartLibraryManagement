// Dr Hedgewar Library | navigation and quick actions
(() => {
  function openAnchorTarget() {
    const id = decodeURIComponent(window.location.hash.slice(1));
    if (!id) return;
    const target = document.getElementById(id);
    if (!target) return;
    if (target.tagName === "DETAILS") target.open = true;
    requestAnimationFrame(() => target.scrollIntoView({ behavior: "smooth", block: "start" }));
  }
  document.addEventListener("DOMContentLoaded", () => {
    const menu = document.getElementById("mobileMoreMenu");
    const trigger = document.getElementById("mobileMoreButton");
    const close = document.getElementById("closeMobileMenu");
    if (menu && trigger) {
      const setOpen = (value) => {
        menu.hidden = !value;
        menu.classList.toggle("open", value);
        trigger.setAttribute("aria-expanded", String(value));
      };
      trigger.addEventListener("click", () => setOpen(menu.hidden));
      close?.addEventListener("click", () => { setOpen(false); trigger.focus(); });
      document.addEventListener("keydown", e => {
        if (e.key === "Escape" && !menu.hidden) { setOpen(false); trigger.focus(); }
      });
      document.addEventListener("click", e => {
        if (!menu.hidden && !menu.contains(e.target) && !trigger.contains(e.target)) setOpen(false);
      });
      setOpen(false);
    }
    openAnchorTarget();
  });
  window.addEventListener("hashchange", openAnchorTarget);
})();
