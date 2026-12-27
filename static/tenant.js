(() => {
  const byId = id => document.getElementById(id);
  const all = selector => [...document.querySelectorAll(selector)];
  const root = document.documentElement;
  try { root.classList.toggle('dark', localStorage.ncNight === '1'); } catch {}
  byId('night').onclick = () => {
    const mode = root.classList.toggle('dark');
    try { localStorage.ncNight = mode ? '1' : '0'; } catch {}
  };
  all('[data-modal]').forEach(b => b.onclick = () => byId(b.dataset.modal).showModal());
  all('[data-close]').forEach(b => b.onclick = () => b.closest('dialog').close());
  function copy(button, value) {
    const label = button.innerHTML;
    button.onclick = async () => {
      try {
        await navigator.clipboard.writeText(value);
        button.textContent = '已复制';
        setTimeout(() => button.innerHTML = label, 1600);
      } catch { prompt('请手动复制', value); }
    };
  }
  all('[data-copy]').forEach(b => copy(b, b.dataset.copy === 'url' ? location.href :
    document.querySelector(b.dataset.copy).textContent));
  const headings = all('#article h2,#article h3');
  function highlight() {
    const docs = !byId('stock') || byId('docs').getBoundingClientRect().top < 160 ||
      (scrollY > 0 && scrollY + innerHeight >= root.scrollHeight - 2);
    all('[data-tab]').forEach(a => a.classList.toggle('active', a.dataset.tab === (docs ? 'docs' : 'stock')));
    let index = 0;
    headings.forEach((h,i) => { if (h.getBoundingClientRect().top < 140) index = i; });
    all('.toc').forEach(t => t.querySelectorAll('a').forEach((a,i) => a.classList.toggle('active', i === index)));
  }
  if (byId('stock')) {
    all('[data-tab]').forEach(a => a.href = '#' + a.dataset.tab);
    for (const row of all('[data-group]')) {
      row.addEventListener('click', e => {
        if (e.target.closest('a') || window.getSelection()?.toString()) return;
        const body = byId('scheduleBody');
        const title = document.createElement('h3');
        title.textContent = row.querySelector('.schedule').firstChild.textContent;
        body.replaceChildren(title);
        row.querySelectorAll('.price,.description').forEach(el => body.append(el.cloneNode(true)));
        for (const other of all('[data-group]').filter(el => el.dataset.group === row.dataset.group)) {
          const line = document.createElement('div');
          line.className = 'slots';
          if (other.classList.contains('unit')) {
            line.textContent = '现货 · ' + other.dataset.count + ' 台';
            line.append(other.querySelector('.slots').cloneNode(true));
          } else {
            line.textContent = '可预订 · ' + other.children[2].textContent + ' · ' + other.dataset.count + ' 台';
          }
          body.append(line);
        }
        byId('schedule').showModal();
      });
    }
    byId('filter').onchange = e => {
      for (const [id, total] of [['units','available'],['table','reservable']]) {
        let sum = 0;
        all('#' + id + ' [data-group]').forEach(el => {
          el.hidden = !!e.target.value && el.dataset.group !== e.target.value;
          if (!el.hidden) sum += Number(el.dataset.count);
        });
        byId(total).textContent = '共 ' + sum + ' 台';
        byId(id).querySelector('.empty').hidden = !!sum;
      }
      highlight();
    };
    byId('query').oninput = e => {
      const q = e.target.value.trim().toLowerCase();
      all('[data-search]').forEach(a => a.hidden = !a.dataset.search.toLowerCase().includes(q));
      all('.guide').forEach(card => {
        const n = card.querySelectorAll('a:not([hidden])').length;
        card.hidden = !n;
        card.querySelector('small').textContent = n + ' 篇';
      });
      byId('guides').querySelector('.empty').hidden = !!document.querySelector('.guide:not([hidden])');
    };
    if (byId('pt')) {
      byId('siteQuery').oninput = byId('siteFilter').onchange = () => {
        const q = byId('siteQuery').value.trim().toLowerCase();
        const f = byId('siteFilter').value;
        let count = 0;
        all('[data-key]').forEach(el => {
          const d = el.dataset;
          const match = !f || d.box+'盒' === f || (f === '有 HR 记录' && d.hr === '1') ||
            (f === '登记或备案' && /登记|备案/.test(d.key));
          el.hidden = !match || !d.key.toLowerCase().includes(q);
          if (!el.hidden) count++;
        });
        byId('siteCount').textContent = count + ' 站';
        document.querySelector('.sites .empty').hidden = !!count;
      };
    }
  } else {
    headings.forEach((h,i) => h.id = 'section-' + i);
    all('.toc').forEach(nav => {
      if (headings.length) nav.innerHTML = '<strong>本文目录</strong>';
      for (const h of headings) {
        const a = document.createElement('a');
        a.textContent = h.textContent;
        a.href = '#' + h.id;
        a.onclick = () => byId('menu').close();
        nav.append(a);
      }
    });
    all('#article img').forEach(pic => pic.onclick = () => {
      const box = byId('zoom'), img = box.querySelector('img');
      img.className = '';
      img.src = pic.src;
      img.onclick = () => img.classList.toggle('full');
      box.querySelector('span').textContent = pic.alt;
      box.showModal();
    });
    all('#article pre').forEach(pre => {
      const b = document.createElement('button');
      b.textContent = '复制';
      copy(b, pre.textContent);
      pre.prepend(b);
    });
  }
  addEventListener('scroll',highlight,{passive:true});
  highlight();
})();
