(() => {
  const el = name => document.getElementById('nc-' + name);
  const dialog = el('dialog');
  const labels = {queued:'排队中', running:'执行中', retrying:'等待重试', failed:'失败', success:'完成'};
  const url = id => '/servers/' + id + '/monitor';
  let selected = null;
  const polling = new Set();

  function render(data) {
    const d = data.deployment, r = d.report;
    const job = data.job;
    el('title').textContent = data.name + ' · 限速面板';
    el('status').textContent = job.status ? labels[job.status] + ' · ' + job.message +
      (job.attempt ? '（第 ' + job.attempt + ' 次）' : '') : '暂无部署记录，已有面板可先检测状态';
    el('status').classList.toggle('nc-error', job.status === 'failed');
    el('config').hidden = data.configured;
    el('info').replaceChildren();
    if (r) {
      const a = document.createElement('a');
      a.href = 'http://' + data.ip + ':' + d.port;
      a.target = '_blank';
      a.rel = 'noreferrer';
      a.textContent = '打开面板 ↗';
      const p = document.createElement('p');
      p.textContent = '上次检测 ' + d.checked + ' · ' + r.version + ' · ' + (r.monitor_only ? '仅监控' : '自动托管');
      el('info').append(a,p);
      const fields = [['主控', r.bound], ['专属密钥', d.key_id && !d.revoked_at && r.bound],
        ['限速数据', r.fresh], ['qB', r.qb], ['Vertex', r.vertex], ['Client ID', r.client]];
      for (const [name,ok] of fields) {
        const span = document.createElement('span');
        span.className = 'badge ' + (ok ? 'ok' : 'warn');
        span.textContent = name + (ok ? ' ✓' : ' 待核实');
        el('info').append(span);
      }
      const detail = document.createElement('details');
      const title = document.createElement('summary');
      title.textContent = '查看管理地址';
      const pre = document.createElement('pre');
      pre.textContent = data.summary.split('📊 Netcup 限速面板').pop().trim();
      detail.append(title, pre);
      el('info').append(detail);
    }
    el('options').hidden = !!r;
    el('controls').disabled = ['queued','running','retrying'].includes(job.status);
    for (const button of dialog.querySelectorAll('[data-action]')) {
      button.disabled = !data.configured && ['deploy','inject'].includes(button.dataset.action);
    }
  }

  async function refresh(id) {
    if (polling.has(id)) return;
    polling.add(id);
    try {
      const response = await fetch(url(id), {cache:'no-store'});
      if (response.redirected) throw Error('请重新登录');
      const data = await response.json();
      if (!response.ok) throw Error(data.error);
      if (selected === id && dialog.open) {
        render(data);
        el('port').placeholder = data.default_port || '随机 20000–60000';
      }
      const active = ['queued','running','retrying'].includes(data.job.status);
      const summary = document.getElementById('summary-' + id);
      if (summary && !active) summary.textContent = data.summary || '暂无摘要，先执行一次任务。';
      const badge = document.querySelector('[data-monitor="' + id + '"] [data-monitor-label]');
      if (badge) badge.textContent = '限速面板' + (active ? ' · ' + labels[data.job.status] :
        data.job.status === 'failed' ? ' · 异常' : data.deployment.port ? ' · 已安装' : '');
      if (active) setTimeout(() => refresh(id), 2500);
    } catch (err) {
      if (selected === id) el('status').textContent = err.message;
    } finally { polling.delete(id); }
  }

  document.querySelectorAll('[data-monitor]').forEach(button => {
    const id = button.dataset.monitor;
    if (button.dataset.busy === '1') refresh(id);
    button.addEventListener('click', () => {
      selected = id;
      el('title').textContent = '限速面板';
      el('status').textContent = '读取中…';
      el('info').replaceChildren();
      el('controls').disabled = true;
      el('options').open = false;
      el('port').value = '';
      el('password').value = '';
      dialog.showModal();
      refresh(id);
    });
  });
  dialog.addEventListener('close', () => { selected = null; el('password').value = ''; });
  el('controls').addEventListener('click', async event => {
    const action = event.target.dataset.action;
    if (!action) return;
    const id = selected;
    const body = {action};
    if (action === 'uninstall') {
      if (!confirm('卸载限速面板并撤销本机自动密钥？保留数据和配置。')) return;
      body.confirm = true;
    }
    if (action === 'update' && !confirm('更新标准目录中的容器？将备份原配置，保留登录密码、数据和端口。')) return;
    if (['install','deploy'].includes(action) && !el('options').hidden) {
      if (!el('port').reportValidity()) return;
      body.port = el('port').value;
      body.password = el('password').value;
    }
    el('controls').disabled = true;
    try {
      const res = await panelFetch(url(id), {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
      if (res.redirected) throw Error('请重新登录');
      const data = await res.json();
      if (!res.ok) throw Error(data.error || '操作失败');
      if (selected === id) el('password').value = '';
      refresh(id);
    } catch (err) {
      if (selected !== id) return;
      el('status').textContent = err.message;
      el('controls').disabled = false;
    }
  });
})();
