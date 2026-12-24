/**
 * secaudit —— 设置页（Client 半）
 *
 * 设置 → 「安全审查」：安装闸门、通行证有效期、依赖查询、注入原文、maxFiles、默认可信域。
 * 真正的读写和持久化在 Host 半的 /local-secaudit/config 路由；这里只画表单。
 */
window.__ModuleLoader__.load({
  id: '@ugoiaxnuhc/dsh-plugin-secaudit',
  factory(require) {
    const React = require('react');
    const h = React.createElement;
    const NS = 'secaudit';

    const zh = {
      title: '安全审查',
      intro: '安装前的插件审查、依赖漏洞查询和安装闸门。修改后保存，插件会自动重载。',
      gateEnabled: '启用安装闸门',
      gateEnabledHint: 'Agent 调 plugin_manager 安装插件前，必须先扫描同一目标。',
      gateTtlMinutes: '安装通行证有效期（分钟）',
      gateTtlMinutesHint: '范围 {min}–{max} 分钟；超时后重新扫描。',
      auditDeps: '查询依赖已知漏洞',
      auditDepsHint: '只查能确定版本的依赖；不会安装或执行依赖。',
      showInjectionText: '在报告里回显注入原文',
      showInjectionTextHint: '默认隐藏，只保留 file:line，避免报告自己搬运注入。',
      maxFiles: '最多扫描文件数',
      maxFilesHint: '范围 {min}–{max}；大仓库会被截断。',
      allowDomains: '默认临时可信域',
      allowDomainsHint: '逗号分隔；只影响单次扫描。',
      keepScans: '保留扫描历史',
      keepScansHint: '审查台最多保留多少份（{min}–{max}）。',
      workerThreads: '扫描线程数',
      workerThreadsHint: '范围 {min}–{max}；1 表示在主线程扫描。',
      openConsole: '打开审查台',
      consoleUnavailable: '拿不到宿主地址：先在对话里跑一次审查，报告会写到 ~/secaudit-reports。',
      save: '保存',
      saving: '保存中…',
      saved: '已保存，插件正在重载',
      failed: '保存失败，请重试',
      loadFailed: '读取配置失败。确认「安全审查」插件已启用，然后点重试。',
      retry: '重试',
      loading: '读取中…',
      reloadHint: '保存后本页会重新加载配置；如果没刷新，重新打开设置即可。',
    };

    const en = {
      title: 'Security audit',
      intro: 'Audit plugins before installing, dependency advisories, and the install gate. Saving reloads the plugin.',
      gateEnabled: 'Enable install gate',
      gateEnabledHint: 'The Agent must scan the same target before plugin_manager installs it.',
      gateTtlMinutes: 'Pass lifetime (minutes)',
      gateTtlMinutesHint: 'Range {min}–{max} minutes; rescan after it expires.',
      auditDeps: 'Check dependency advisories',
      auditDepsHint: 'Only for dependencies with a known version; nothing is installed or executed.',
      showInjectionText: 'Show raw prompt-injection text',
      showInjectionTextHint: 'Off by default; reports keep only file:line.',
      maxFiles: 'Max files to scan',
      maxFilesHint: 'Range {min}–{max}; large repositories are truncated.',
      allowDomains: 'Default temporary trusted domains',
      allowDomainsHint: 'Comma separated; applies to one scan.',
      keepScans: 'Keep scan history',
      keepScansHint: 'How many scans the console keeps ({min}–{max}).',
      workerThreads: 'Scan threads',
      workerThreadsHint: 'Range {min}–{max}; 1 scans on the main thread.',
      openConsole: 'Open console',
      consoleUnavailable: 'Host URL unavailable: run one audit from chat first; reports go to ~/secaudit-reports.',
      save: 'Save',
      saving: 'Saving…',
      saved: 'Saved; the plugin is reloading',
      failed: 'Save failed; try again',
      loadFailed: 'Could not read the config. Check that the security audit plugin is enabled, then retry.',
      retry: 'Retry',
      loading: 'Loading…',
      reloadHint: 'The config reloads after saving; reopen Settings if this page goes stale.',
    };

    const CSS = `
      .sa-section{max-width:760px;color:var(--dsw-alias-label-primary,#1a1a1a);display:flex;flex-direction:column;gap:12px}
      .sa-title{margin:0;font-size:18px;font-weight:600}
      .sa-intro{margin:0;color:var(--dsw-alias-label-secondary,#666);font-size:13px}
      .sa-rows{display:flex;flex-direction:column;margin-top:2px}
      .sa-row{display:flex;align-items:center;justify-content:space-between;gap:20px;padding:12px 0;border-top:.5px solid var(--dsw-alias-border-l1,rgba(0,0,0,.1))}
      .sa-row:first-child{border-top:0}
      .sa-label{font-size:13px;font-weight:500}
      .sa-hint{font-size:12px;color:var(--dsw-alias-label-secondary,#666);margin-top:3px;line-height:1.5}
      .sa-control{flex:0 0 auto;display:flex;align-items:center;gap:6px}
      .sa-control input[type=number],.sa-control input[type=text]{width:180px;padding:5px 8px;border:.5px solid var(--dsw-alias-border-l1,rgba(0,0,0,.12));border-radius:6px;background:var(--dsw-alias-bg-layer-1,#fff);color:inherit;font:inherit;font-size:13px}
      .sa-control input[type=checkbox]{width:16px;height:16px;accent-color:var(--dsw-alias-brand-primary,#247bbf)}
      .sa-actions{display:flex;align-items:center;gap:10px;margin-top:4px}
      .sa-save{padding:6px 14px;border:0;border-radius:6px;background:var(--dsw-alias-brand-primary,#247bbf);color:#fff;font:inherit;font-size:13px;cursor:pointer}
      .sa-save:disabled{opacity:.5;cursor:default}
      .sa-status{font-size:12px;color:var(--dsw-alias-label-secondary,#666)}
      .sa-error{display:flex;flex-direction:column;gap:10px;color:var(--dsw-alias-state-error-primary,#d8483a)}
    `;

    function Row({ label, hint, children }) {
      return h('div', { className: 'sa-row' },
        h('div', null,
          h('div', { className: 'sa-label' }, label),
          h('div', { className: 'sa-hint' }, hint)),
        h('div', { className: 'sa-control' }, children));
    }

    function formatHint(template, range) {
      const values = range && typeof range === 'object' ? range : {};
      return String(template == null ? '' : template).replace(/\{(\w+)\}/g, (match, key) => (
        values[key] === undefined || values[key] === null ? match : String(values[key])
      ));
    }

    /** 设置左侧导航的护盾图标，跟 DSH 菜单图标同一套线条画法。 */
    function ShieldIcon(props) {
      const size = typeof props?.size === 'number' && props.size > 0 ? props.size : 16;
      return h('svg', {
        viewBox: '0 0 24 24',
        width: size,
        height: size,
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 1.8,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': true,
        style: { display: 'block' },
      },
      h('path', { d: 'M12 3.2 19 6v5.6c0 4.4-3 8-7 9.2-4-1.2-7-4.8-7-9.2V6l7-2.8Z' }),
      h('path', { d: 'm9.2 12 2 2 3.6-4' }));
    }

    function SettingsPanel(props) {
      const t = (props && props.t) || ((key) => key);
      const [state, setState] = React.useState(null);
      const [status, setStatus] = React.useState('idle');
      const [errorText, setErrorText] = React.useState('');

      const load = React.useCallback(() => {
        let alive = true;
        setStatus('idle');
        const attempt = (n) => {
          fetch(`${location.origin}/local-secaudit/config`, { credentials: 'same-origin' })
            .then(async (response) => {
              const value = await response.json().catch(() => null);
              if (!alive) return;
              if (response.ok && value?.ok === true) {
                setState({ ...value.config, _webUrl: value.webUrl || '', _limits: value.limits || {}, _defaults: value.defaults || {} });
                setStatus('idle');
                return;
              }
              if (n < 2) window.setTimeout(() => attempt(n + 1), 700);
              else setStatus('loadFailed');
            })
            .catch(() => {
              if (!alive) return;
              if (n < 2) window.setTimeout(() => attempt(n + 1), 700);
              else setStatus('loadFailed');
            });
        };
        attempt(0);
        return () => { alive = false; };
      }, []);

      React.useEffect(() => load(), [load]);

      const update = (key, value) => setState((current) => (current === null ? current : { ...current, [key]: value }));

      const openConsole = () => {
        const base = state && state._webUrl ? String(state._webUrl).replace(/\/+$/, '') : '';
        if (!base) { setStatus('consoleUnavailable'); return; }
        window.open(base + '/local-secaudit/view', '_blank', 'noopener');
      };

      const save = () => {
        if (state === null) return;
        setErrorText('');
        setStatus('saving');
        fetch(`${location.origin}/local-secaudit/config`, {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            gateEnabled: state.gateEnabled === true,
            gateTtlMinutes: Number(state.gateTtlMinutes),
            auditDeps: state.auditDeps === true,
            showInjectionText: state.showInjectionText === true,
            maxFiles: Number(state.maxFiles),
            keepScans: Number(state.keepScans),
            workerThreads: Number(state.workerThreads),
            allowDomains: String(state.allowDomains ?? ''),
          }),
        })
          .then((response) => response.json().catch(() => null))
          .then((value) => {
            if (value?.ok === true) {
              setState({ ...value.config, _webUrl: value.webUrl || '', _limits: value.limits || {}, _defaults: value.defaults || {} });
              setStatus('saved');
              window.setTimeout(() => setStatus('idle'), 2500);
            } else {
              setErrorText(value?.message || value?.error || '');
              setStatus('failed');
            }
          })
          .catch(() => { setErrorText(''); setStatus('failed'); });
      };

      if (state === null) {
        return h('div', { className: 'sa-section' },
          h('style', null, CSS),
          h('h2', { className: 'sa-title' }, t('title')),
          status === 'loadFailed'
            ? h('div', { className: 'sa-error' },
              h('p', { className: 'sa-intro' }, t('loadFailed')),
              h('div', { className: 'sa-actions' },
                h('button', { type: 'button', className: 'sa-save', onClick: load }, t('retry'))))
            : h('p', { className: 'sa-intro' }, t('loading')));
      }

      const limits = state._limits || {};
      const defaults = state._defaults || {};
      const rangeHint = (key, textKey) => formatHint(t(textKey), limits[key]);
      const aria = (key) => String(t(key));

      return h('div', { className: 'sa-section' },
        h('style', null, CSS),
        h('h2', { className: 'sa-title' }, t('title')),
        h('p', { className: 'sa-intro' }, t('intro')),
        h('div', { className: 'sa-rows' },
          h(Row, { label: t('gateEnabled'), hint: t('gateEnabledHint') },
            h('input', {
              type: 'checkbox',
              'aria-label': aria('gateEnabled'),
              checked: state.gateEnabled === true,
              onChange: (event) => update('gateEnabled', event.target.checked),
            })),
          h(Row, { label: t('gateTtlMinutes'), hint: rangeHint('gateTtlMinutes', 'gateTtlMinutesHint') },
            h('input', {
              type: 'number', min: limits.gateTtlMinutes?.min, max: limits.gateTtlMinutes?.max,
              'aria-label': aria('gateTtlMinutes'),
              value: state.gateTtlMinutes ?? defaults.gateTtlMinutes ?? 10,
              onChange: (event) => update('gateTtlMinutes', event.target.value),
            })),
          h(Row, { label: t('auditDeps'), hint: t('auditDepsHint') },
            h('input', {
              type: 'checkbox',
              'aria-label': aria('auditDeps'),
              checked: state.auditDeps === true,
              onChange: (event) => update('auditDeps', event.target.checked),
            })),
          h(Row, { label: t('showInjectionText'), hint: t('showInjectionTextHint') },
            h('input', {
              type: 'checkbox',
              'aria-label': aria('showInjectionText'),
              checked: state.showInjectionText === true,
              onChange: (event) => update('showInjectionText', event.target.checked),
            })),
          h(Row, { label: t('maxFiles'), hint: rangeHint('maxFiles', 'maxFilesHint') },
            h('input', {
              type: 'number', min: limits.maxFiles?.min, max: limits.maxFiles?.max,
              'aria-label': aria('maxFiles'),
              value: state.maxFiles ?? defaults.maxFiles ?? 6000,
              onChange: (event) => update('maxFiles', event.target.value),
            })),
          h(Row, { label: t('keepScans'), hint: rangeHint('keepScans', 'keepScansHint') },
            h('input', {
              type: 'number', min: limits.keepScans?.min, max: limits.keepScans?.max,
              'aria-label': aria('keepScans'),
              value: state.keepScans ?? defaults.keepScans ?? 200,
              onChange: (event) => update('keepScans', event.target.value),
            })),
          h(Row, { label: t('workerThreads'), hint: rangeHint('workerThreads', 'workerThreadsHint') },
            h('input', {
              type: 'number', min: limits.workerThreads?.min, max: limits.workerThreads?.max,
              'aria-label': aria('workerThreads'),
              value: state.workerThreads ?? defaults.workerThreads ?? 4,
              onChange: (event) => update('workerThreads', event.target.value),
            })),
          h(Row, { label: t('allowDomains'), hint: t('allowDomainsHint') },
            h('input', {
              type: 'text',
              maxLength: limits.allowDomains?.maxLength,
              'aria-label': aria('allowDomains'),
              value: state.allowDomains ?? '',
              onChange: (event) => update('allowDomains', event.target.value),
            }))),
        h('div', { className: 'sa-actions' },
          h('button', {
            type: 'button', className: 'sa-save',
            disabled: status === 'saving',
            onClick: save,
          }, status === 'saving' ? t('saving') : t('save')),
          h('button', { type: 'button', className: 'sa-save', onClick: openConsole }, t('openConsole')),
          h('span', { className: 'sa-status' },
            status === 'saved' ? t('saved') : status === 'failed' ? (errorText || t('failed')) : status === 'consoleUnavailable' ? t('consoleUnavailable') : t('reloadHint'))));
    }

    return {
      inject: ['locale', 'slots'],
      apply(ctx) {
        ctx.effect(() => ctx.locale.register(NS, 'zh', zh), 'secaudit: zh');
        ctx.effect(() => ctx.locale.register(NS, 'en', en), 'secaudit: en');
        const t = ctx.locale.bind(NS);

        ctx.effect(() => ctx.slots.inject('settings.section', () => ctx.slots.register({
          name: 'settings.section',
          id: 'secaudit',
          order: 31,
          label: () => t('title'),
          inject: () => ({ t }),
        }, SettingsPanel)), 'secaudit: settings section');

        ctx.effect(() => ctx.slots.inject('settings.section.icon', () => ctx.slots.register({
          name: 'settings.section.icon',
          id: 'secaudit',
          order: 31,
        }, ShieldIcon)), 'secaudit: settings icon');
      },
    };
  },
});
