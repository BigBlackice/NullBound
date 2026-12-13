/* Client-side rail resizing avoids server callbacks and inspector rebuilds. */
(() => {
  if (window.__nullboundRailResize) return;
  window.__nullboundRailResize = true;
  let drag = null;
  let frame = null;
  function limits(shell) {
    const rail = shell.querySelector('.rail').getBoundingClientRect().width;
    return {min: 300, max: Math.max(300, Math.min(800, shell.clientWidth - rail - 300))};
  }
  function update(shell, handle, width) {
    const range = limits(shell);
    width = Math.round(Math.max(range.min, Math.min(range.max, width)));
    shell.style.setProperty('--launchpad-inspector-width', width + 'px');
    handle.setAttribute('aria-valuenow', width);
    handle.setAttribute('aria-valuemax', range.max);
  }
  function separator(event) {
    const handle = event.target.closest?.('.inspector-resize-handle');
    const shell = handle?.closest('.launchpad-mode:not(.inspector-collapsed)');
    return shell && window.innerWidth > 880 ? {handle, shell} : null;
  }
  document.addEventListener('pointerdown', event => {
    const target = separator(event);
    if (!target || event.button !== 0) return;
    drag = {...target, pointer: event.pointerId, x: event.clientX,
      width: target.shell.querySelector('.inspector').getBoundingClientRect().width, delta: 0};
    target.handle.setPointerCapture(event.pointerId);
    target.shell.classList.add('resizing-inspector');
    event.preventDefault();
  });
  document.addEventListener('pointermove', event => {
    if (!drag || event.pointerId !== drag.pointer) return;
    drag.delta = drag.x - event.clientX;
    if (frame === null) frame = requestAnimationFrame(() => {
      frame = null;
      if (drag) update(drag.shell, drag.handle, drag.width + drag.delta);
    });
  });
  function finish(event) {
    if (!drag || event.pointerId !== drag.pointer) return;
    const ended = drag;
    drag = null;
    update(ended.shell, ended.handle, ended.width + ended.delta);
    ended.shell.classList.remove('resizing-inspector');
    if (ended.handle.hasPointerCapture(ended.pointer)) ended.handle.releasePointerCapture(ended.pointer);
    if (frame !== null) cancelAnimationFrame(frame);
    frame = null;
  }
  document.addEventListener('pointerup', finish);
  document.addEventListener('pointercancel', finish);
  document.addEventListener('lostpointercapture', finish);
  function reset(target) {
    target.shell.style.removeProperty('--launchpad-inspector-width');
    target.handle.setAttribute('aria-valuenow', Math.round(target.shell.querySelector('.inspector').getBoundingClientRect().width));
    target.handle.setAttribute('aria-valuemax', limits(target.shell).max);
  }
  document.addEventListener('dblclick', event => {
    const target = separator(event);
    if (target) reset(target);
  });
  document.addEventListener('keydown', event => {
    const target = separator(event);
    if (!target || !['ArrowLeft', 'ArrowRight', 'Home'].includes(event.key)) return;
    event.preventDefault();
    if (event.key === 'Home') return reset(target);
    const width = target.shell.querySelector('.inspector').getBoundingClientRect().width;
    update(target.shell, target.handle, width + (event.key === 'ArrowLeft' ? 20 : -20));
  });
  document.addEventListener('focusin', event => {
    const target = separator(event);
    if (target) {
      target.handle.setAttribute('aria-valuenow', Math.round(target.shell.querySelector('.inspector').getBoundingClientRect().width));
      target.handle.setAttribute('aria-valuemax', limits(target.shell).max);
    }
  });
})();
