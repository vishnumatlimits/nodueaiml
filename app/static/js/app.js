/* NoDue Portal – small progressive-enhancement layer. Every page works without JS except live autosave. */
(() => {
  'use strict';
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || '';
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];

  // ---- toasts -------------------------------------------------------------------------
  const toastBox = $('#toasts');
  const toast = (msg, level = 'success', ms = 2600) => {
    const el = document.createElement('div');
    el.className = `toast ${level}`; el.textContent = msg; el.setAttribute('role', 'status');
    toastBox.appendChild(el);
    setTimeout(() => { el.classList.add('out'); setTimeout(() => el.remove(), 320); }, ms);
  };
  $$('.toast', toastBox).forEach((el) => setTimeout(() => { el.classList.add('out'); setTimeout(() => el.remove(), 320); }, 5000));

  // ---- fetch with CSRF ---------------------------------------------------------------
  const post = async (url, body) => {
    const res = await fetch(url, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-Token': csrf, 'X-Requested-With': 'fetch' },
      body: JSON.stringify(body || {}),
    });
    if (res.status === 401) { location.href = '/login'; throw new Error('signed out'); }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  };

  // ---- confirm dialogs ----------------------------------------------------------------
  document.addEventListener('click', (e) => {
    const b = e.target.closest('[data-confirm]');
    if (b && !window.confirm(b.dataset.confirm)) e.preventDefault();
  });

  // ---- mobile sidebar -----------------------------------------------------------------
  $$('[data-toggle-sidebar]').forEach((b) => b.addEventListener('click', () => document.body.classList.toggle('nav-open')));
  $$('[data-print-page]').forEach((button) => button.addEventListener('click', () => window.print()));
  $$('[data-category-details]').forEach((button) => button.addEventListener('click', () => {
    const open = button.dataset.categoryDetails === 'open';
    $$('.category-approvals details').forEach((details) => { details.open = open; });
  }));

  // ---- live filters: text box + dropdowns (options are built from data-<key> on rows) ---------
  const norm = (v) => (v || '').trim();
  const natural = (x, y) => x.localeCompare(y, undefined, { numeric: true, sensitivity: 'base' });
  const scopeOf = (el) => el.closest('.card') || el.closest('main') || document;
  const applyFilters = (scope) => {
    const q = norm($('.js-filter', scope)?.value).toLowerCase();
    const sels = $$('.js-sel-filter', scope).map((s) => [s.dataset.key, s.value]);
    $$('.filter-row', scope).forEach((row) => {
      const hit = (!q || (row.dataset.search || '').includes(q)) && sels.every(([k, v]) => !v || norm(row.dataset[k]) === v);
      row.hidden = !hit;
    });
    $$('.subject-card, details.grp', scope).forEach((box) => {
      const rows = $$('.filter-row', box);
      if (rows.length) box.hidden = rows.every((r) => r.hidden) && (q || sels.some(([, v]) => v));
    });
  };
  $$('.js-filter').forEach((input) => input.addEventListener('input', () => applyFilters(scopeOf(input))));
  $$('.js-sel-filter').forEach((sel) => {
    const scope = scopeOf(sel);
    const values = [...new Set($$('.filter-row', scope).map((r) => norm(r.dataset[sel.dataset.key])).filter(Boolean))].sort(natural);
    values.forEach((v) => sel.add(new Option(v, v)));
    sel.addEventListener('change', () => applyFilters(scope));
  });

  // ---- section-wise faculty mapping rows --------------------------------------------------------
  const addSectionRow = (box, section = '', fid = '') => {
    const row = $('.sec-tpl', box).content.firstElementChild.cloneNode(true);
    $('input', row).value = section; $('select', row).value = fid;
    $('.sec-rows', box).appendChild(row);
  };
  const syncAssignmentMode = (select) => {
    const row = $('.assignment-map-editor', select.form);
    if (!row) return;
    const needsFaculty = select.value === 'faculty';
    row.hidden = !needsFaculty;
    $$('select', row).forEach((field) => {
      field.required = needsFaculty && !['assignmentBranches', 'assignmentSections'].includes(field.name);
    });
    const mentorYears = $('.js-mentor-years', select.form);
    if (mentorYears) mentorYears.hidden = needsFaculty;
  };
  const addAssignmentMap = (editor, mapping = {}) => {
    const row = $('.assignment-map-template', editor).content.firstElementChild.cloneNode(true);
    Object.entries({
      assignmentYears: mapping.year,
      assignmentBranches: mapping.branch,
      assignmentSections: mapping.section,
      assignmentFacultyIds: mapping.facultyId,
    }).forEach(([name, value]) => { if (value) $(`[name="${name}"]`, row).value = value; });
    $('.assignment-map-rows', editor).appendChild(row);
  };
  const syncSubcategorySelect = (categorySelect) => {
    const subcategorySelect = categorySelect.form.elements.subcategoryCode;
    if (!subcategorySelect) return;
    const current = subcategorySelect.value;
    $$('option[data-category]', subcategorySelect).forEach((option) => {
      option.hidden = option.dataset.category !== categorySelect.value;
      option.disabled = option.hidden;
    });
    if (!current || subcategorySelect.selectedOptions[0]?.disabled) subcategorySelect.value = '';
  };
  $$('[data-category-select]').forEach((select) => {
    syncSubcategorySelect(select);
    select.addEventListener('change', () => syncSubcategorySelect(select));
  });
  $$('.js-assignment-mode').forEach((select) => {
    syncAssignmentMode(select);
    select.addEventListener('change', () => syncAssignmentMode(select));
  });
  document.addEventListener('click', (e) => {
    const add = e.target.closest('[data-add-section]');
    if (add) addSectionRow(add.closest('.sec-map'));
    const rm = e.target.closest('[data-remove-row]');
    if (rm) rm.closest('.sec-row').remove();
    const addMap = e.target.closest('[data-add-assignment-map]');
    if (addMap) addAssignmentMap(addMap.closest('.assignment-map-editor'));
    const removeMap = e.target.closest('[data-remove-assignment-map]');
    if (removeMap) removeMap.closest('.assignment-map-row').remove();
  });

  // ---- edit dialogs: fill the form from data-json and open --------------------------------
  $$('[data-edit]').forEach((btn) => btn.addEventListener('click', () => {
    const dlg = document.getElementById(btn.dataset.dialog); const form = $('form', dlg);
    form.action = btn.dataset.action;
    const data = JSON.parse(btn.dataset.json || '{}');
    Object.entries(data).forEach(([k, v]) => { const f = form.elements[k]; if (f && f.type !== 'checkbox' && !(f instanceof RadioNodeList)) f.value = v; });
    const checks = JSON.parse(btn.dataset.checks || '{}');
    $$('input[type="checkbox"]', form).forEach((input) => {
      if (Object.prototype.hasOwnProperty.call(checks, input.name)) {
        input.checked = checks[input.name].map(String).includes(input.value);
      }
    });
    $$('.js-assignment-mode', form).forEach(syncAssignmentMode);
    const categorySelect = $('[data-category-select]', form);
    if (categorySelect) syncSubcategorySelect(categorySelect);
    const mapEditor = $('.assignment-map-editor', form);
    if (mapEditor) {
      $('.assignment-map-rows', mapEditor).innerHTML = '';
      const mappings = data.facultyAssignments || [];
      if (mappings.length) mappings.forEach((mapping) => addAssignmentMap(mapEditor, mapping));
      else addAssignmentMap(mapEditor);
      $$('.js-assignment-mode', form).forEach(syncAssignmentMode);
    }
    const map = $('.sec-map', form);
    if (map) { $('.sec-rows', map).innerHTML = ''; (data.sections || []).forEach((s) => addSectionRow(map, s.section, s.facultyId)); }
    dlg.showModal();
  }));
  $$('dialog [data-close]').forEach((b) => b.addEventListener('click', () => b.closest('dialog').close()));
  $$('dialog').forEach((d) => d.addEventListener('click', (e) => { if (e.target === d) d.close(); }));

  // ---- subject tables: debounced autosave of checkboxes + remarks --------------------------
  $$('form.js-autosave').forEach((form) => {
    let timer; let pending = false;
    const collect = () => {
      const assignments = {};
      $$('input[name^="assignments["]', form).forEach((inp) => {
        const m = inp.name.match(/^assignments\[([^\]]+)\]\[([^\]]+)\]$/); if (!m) return;
        (assignments[m[1]] ||= {})[m[2]] = inp.type === 'checkbox' ? inp.checked : inp.value;
      });
      return { assignments, subjectCode: form.dataset.subject || '' };
    };
    const save = async () => {
      pending = true; form.classList.add('js-saving');
      try { await post('/faculty/requests/bulk-assignments', collect()); toast('Saved'); }
      catch (err) { toast(err.message || 'Save failed', 'error', 4000); }
      finally { pending = false; form.classList.remove('js-saving'); }
    };
    form.addEventListener('change', () => { clearTimeout(timer); timer = setTimeout(save, 450); });
    form.addEventListener('submit', (e) => { e.preventDefault(); clearTimeout(timer); save(); });
    window.addEventListener('beforeunload', (e) => { if (pending) e.preventDefault(); });
  });

  // ---- "Backup save all": explicit save for subject tables and for toggle tables ------------------
  document.addEventListener('click', async (e) => {
    const saveBtn = e.target.closest('[data-backup-save]');
    if (saveBtn) { saveBtn.closest('.card').querySelector('form.js-autosave')?.requestSubmit(); return; }
    const togBtn = e.target.closest('[data-backup-toggles]');
    if (!togBtn) return;
    const rows = $$('tbody tr', togBtn.closest('.card')).filter((r) => $('.js-toggle', r));
    togBtn.disabled = true;
    try {
      for (const row of rows) {
        const [approve, deny] = $$('.js-toggle', row);
        await post(approve.dataset.endpoint, { action: approve.checked ? 'approve' : deny.checked ? 'deny' : 'pending' });
      }
      toast(`Saved ${rows.length} record(s)`);
    } catch (err) { toast(err.message, 'error', 4000); } finally { togBtn.disabled = false; }
  });

  // ---- approve / deny toggles (mentor + objective rows) -------------------------------------
  const pillFor = (status) => {
    const cls = status === 'Approved' ? 'ok' : status.startsWith('Rejected') ? 'bad' : 'pending';
    return `<span class="pill ${cls}">${status.replace(/[&<>"]/g, '')}</span>`;
  };
  $$('.js-toggle').forEach((box) => box.addEventListener('change', async () => {
    const row = box.closest('tr'); const siblings = $$('.js-toggle', row);
    const action = box.checked ? box.dataset.action : 'pending';
    siblings.forEach((s) => { if (s !== box) s.checked = false; }); siblings.forEach((s) => (s.disabled = true));
    try {
      const res = await post(box.dataset.endpoint, { action });
      $('.js-status', row).innerHTML = pillFor(res.status); row.classList.add('row-flash'); toast('Saved');
    } catch (err) { box.checked = !box.checked; toast(err.message, 'error', 4000); }
    finally { siblings.forEach((s) => (s.disabled = false)); }
  }));

  // ---- bulk approve/revoke: submit via fetch, then reload to show new state ------------------
  $$('form.js-bulk').forEach((form) => form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const body = Object.fromEntries(new FormData(form).entries());
    try { const r = await post(form.action, body); sessionStorage.setItem('flash', `${r.updatedCount} request(s) updated`); location.reload(); }
    catch (err) { toast(err.message, 'error', 4000); }
  }));
  const queued = sessionStorage.getItem('flash'); if (queued) { sessionStorage.removeItem('flash'); toast(queued); }

  // ---- public status page: poll and swap content when something changed ------------------------
  const root = $('#status-root');
  if (root) {
    let last = null;
    const tick = async () => {
      if (document.hidden) return;
      try {
        const res = await fetch(`/api/status/${encodeURIComponent(root.dataset.roll)}`, { headers: { Accept: 'application/json' } });
        if (!res.ok) return;
        const sig = JSON.stringify(await res.json());
        if (last !== null && sig !== last) {
          const html = await (await fetch(location.href)).text();
          const fresh = new DOMParser().parseFromString(html, 'text/html').getElementById('status-root');
          if (fresh) { root.innerHTML = fresh.innerHTML; toast('Status updated', 'success'); }
        }
        last = sig;
      } catch { /* offline: try again next tick */ }
    };
    tick(); setInterval(tick, 20000);
  }

  // ---- upper-case roll number inputs ----------------------------------------------------------
  const roll = $('#roll'); if (roll) roll.addEventListener('input', () => { roll.value = roll.value.toUpperCase(); });

  // ---- background-task progress (HOD subjects page) --------------------------------------------
  const tasks = $('#task-table');
  if (tasks) {
    const render = (list) => list.forEach((t) => {
      const row = $(`tr[data-task="${t.key}"]`, tasks); if (!row) return;
      $('.t-state', row).textContent = t.running ? 'Running…' : t.lastError ? `Failed: ${t.lastError}` : 'Idle';
      $('.t-prog', row).textContent = `${t.processedItems} / ${t.totalItems}`;
      $('.t-last', row).textContent = t.lastCompletedAt ? new Date(t.lastCompletedAt).toLocaleString() : '–';
    });
    const poll = async () => {
      try { const r = await fetch('/hod/background-tasks/status', { headers: { Accept: 'application/json' } }); if (r.ok) render((await r.json()).tasks); } catch { /* ignore */ }
    };
    poll(); setInterval(poll, 3000);
  }
})();
