/**
 * 五问五答：只回答证据能支撑的东西。风险只认 high/critical，能力和提示项单列。
 *
 * 分桶按 finding.family（规则元数据）而不是手写一组规则 id；前五题覆盖不到的高危
 * 发现统一落到「其他发现」，保证任何一条非能力信号都有回答可追溯，也避免在还有
 * 未覆盖发现时给出“没有发现”的结论。
 */
import { isCapabilityFinding } from './score.js';
import type { FindingLike } from './schema.js';

const UNREAD = {
  answer: '未读源码，无法判断；需要 deep=true 下载后静态扫描。',
  evidence: [],
};

const RISK_SEVERITY = new Set(['critical', 'high']);
const PERSIST_RULES = new Set(['exec.persistence', 'exec.service', 'network.server']);
const DOMAIN_SUMMARY_RULE = 'egress.unknown-domains';

/** 聚合后的域名条目（combine.aggregateDomains 的结果）；五问只读取这些字段。 */
interface DomainLike {
  host?: string;
  count?: number;
  sink?: number;
}

export interface AnswerEntry {
  answer: string;
  evidence: string[];
}

export type AnswerKey = '数据发到哪' | '读不读账号/凭证' | '有没有加密/混淆' | '会不会偷偷下载' | '会不会自己发东西' | '能力项' | '其他发现';
export type FiveAnswers = Record<AnswerKey, AnswerEntry> & Record<string, unknown>;

function isRisk(finding: FindingLike): boolean {
  return RISK_SEVERITY.has(finding.severity) && !isCapabilityFinding(finding);
}

/** 中/低风险信号：只说“需要确认”，不写成风险结论。 */
function isWatch(finding: FindingLike): boolean {
  const severity = finding.severity;
  return (severity === 'medium' || severity === 'low') && !isCapabilityFinding(finding);
}

/** capability 与 info 都是“能力/提示项”，不参与风险判定。 */
function isCapabilityItem(finding: FindingLike): boolean {
  return isCapabilityFinding(finding) || finding.severity === 'info';
}

const where = (item: FindingLike): string => (item.file ? item.file + (item.line ? ':' + item.line : '') + ' ' : '') + item.title;

function evidenceOf(list: FindingLike[], limit = 8): string[] {
  return list.slice(0, limit).map(where);
}

function titlesOf(list: FindingLike[], limit = 3): string[] {
  const titles: string[] = [];
  for (const item of list) {
    const title = String((item && item.title) || '').trim();
    if (title && !titles.includes(title)) titles.push(title);
    if (titles.length >= limit) break;
  }
  return titles;
}

/** 从列表里挑 risk/watch 两个视图。 */
function split(list: FindingLike[]): { risk: FindingLike[]; watch: FindingLike[] } {
  return { risk: list.filter(isRisk), watch: list.filter(isWatch) };
}

function familyOf(finding: FindingLike | null | undefined): string {
  return String((finding && finding.family) || '').toLowerCase();
}

/**
 * 所有非能力 finding 只进入一个风险桶；只有域名汇总规则不另算一条风险。
 * 前五题按 family 分：凭据、混淆、执行、外联/网络；其余（dsh/injection/supply/
 * integrity/origin/coverage 等）落在「其他发现」。
 */
function bucketOf(finding: FindingLike): string {
  if (isCapabilityItem(finding)) return 'capability';
  if (finding.ruleId === DOMAIN_SUMMARY_RULE) return 'domain-summary';
  const family = familyOf(finding);
  if (family === 'credential') return 'credential';
  if (family === 'obfuscation') return 'obfuscation';
  if (family === 'exec') return 'download';
  if (family === 'egress' || family === 'network') return 'egress';
  return 'other';
}

export function buildFiveAnswers({ findings, domains, coverage }: { findings?: FindingLike[] | null; domains?: { unknown?: DomainLike[]; all?: DomainLike[] } | null; coverage?: string }): FiveAnswers {
  if (coverage !== 'full') {
    return {
      '数据发到哪': { ...UNREAD },
      '读不读账号/凭证': { ...UNREAD },
      '有没有加密/混淆': { ...UNREAD },
      '会不会偷偷下载': { ...UNREAD },
      '会不会自己发东西': { ...UNREAD },
      '能力项': { ...UNREAD },
      '其他发现': { ...UNREAD },
    };
  }

  const all: FindingLike[] = (findings || []).filter((item) => item && typeof item === 'object');
  const unknown: DomainLike[] = (domains && domains.unknown) || [];
  const allDomains: DomainLike[] = (domains && domains.all) || [];
  const sinkUnknown = unknown.filter((item) => (item.sink ?? 0) > 0);

  const buckets: Record<string, FindingLike[]> = {
    capability: [],
    credential: [],
    obfuscation: [],
    download: [],
    egress: [],
    other: [],
  };
  for (const finding of all) {
    const key = bucketOf(finding);
    if (key === 'domain-summary') continue;
    buckets[key].push(finding);
  }

  const credentials = split(buckets.credential);
  const obfuscation = split(buckets.obfuscation);
  const download = split(buckets.download);
  const egress = split(buckets.egress);
  const other = split(buckets.other);
  const capability = buckets.capability;

  // 持久化能力是 exec 家族的一部分，不能只归到“下载”后就在外发回答里消失。
  const persistence = split(all.filter((item) => PERSIST_RULES.has(item.ruleId)));
  const persistenceCapability = capability.filter((item) => PERSIST_RULES.has(item.ruleId));
  const credentialCapability = capability.filter((item) => familyOf(item) === 'credential');
  const obfuscationCapability = capability.filter((item) => familyOf(item) === 'obfuscation');
  const downloadCapability = capability.filter((item) => familyOf(item) === 'exec');
  const egressCapability = capability.filter((item) => familyOf(item) === 'egress' || familyOf(item) === 'network');

  const credentialRisk = credentials.risk;
  const credentialParts: string[] = [];
  if (credentialRisk.length) credentialParts.push('命中 ' + credentialRisk.length + ' 处高风险凭据读取');
  for (const item of credentialRisk) {
    if (item.ruleId && String(item.ruleId).startsWith('secret.')) credentialParts.push('代码里写死密钥（已隐藏原文）');
  }
  let credentialAnswer = credentialRisk.length
    ? [...new Set(credentialParts)].join('；') + '，需要逐条看上下文。'
    : credentials.watch.length
      ? '没有发现高风险凭据读取；有 ' + credentials.watch.length + ' 处中低风险凭据相关信号，需要人工确认上下文。'
      : credentialCapability.length
        ? '源码中未见读取 SSH、浏览器登录库、DSH 凭据、钱包或剪贴板的高危证据；能力项记录了'
          + titlesOf(credentialCapability).join('、') + '等 ' + credentialCapability.length + ' 条（能力不等于风险）。'
        : '没有发现读取 SSH、浏览器登录库、DSH 凭据、钱包或剪贴板的代码。';

  let obfAnswer = obfuscation.risk.length
    ? '有 ' + obfuscation.risk.length + ' 处高风险混淆/动态执行特征：' + titlesOf(obfuscation.risk).join('；')
    : obfuscation.watch.length
      ? '没有发现高风险混淆；有 ' + obfuscation.watch.length + ' 处中低风险编码/二进制信号：' + titlesOf(obfuscation.watch).join('；')
      : obfuscationCapability.length
        ? '未见中高风险混淆证据；能力项记录了' + titlesOf(obfuscationCapability).join('、') + '等 '
          + obfuscationCapability.length + ' 条（能力不等于风险）。'
        : '源码可读，没有发现混淆、可疑编码或原生二进制。';

  let downloadAnswer = download.risk.length
    ? '有 ' + download.risk.length + ' 处高危执行/写入/动态加载迹象，重点看命中行是不是在拉远程内容或改敏感位置。'
    : download.watch.length
      ? '没有发现高危执行；有 ' + download.watch.length + ' 处中低风险执行/加载信号，需要结合上下文确认。'
      : downloadCapability.length
        ? '未见中高风险命令执行；能力项记录了' + titlesOf(downloadCapability).join('、') + '等 '
          + downloadCapability.length + ' 条（能力不等于风险）。'
        : '没有发现命令执行或动态加载；但要结合网络请求能力一起看。';

  const egressCapabilityTitles = [...new Set([...titlesOf(egressCapability), ...titlesOf(persistenceCapability)])];
  let egressAnswer;
  if (egress.risk.length) {
    egressAnswer = '发现 ' + egress.risk.length + ' 处高风险外发组合，这是要优先处理的。';
    if (egressCapabilityTitles.length) egressAnswer += ' 另记录到能力项：' + egressCapabilityTitles.join('、') + '。';
  } else if (egress.watch.length) {
    egressAnswer = '没有发现高风险外发组合；有 ' + egress.watch.length + ' 处中低风险外发相关信号：'
      + titlesOf(egress.watch).join('；') + '，需要结合域名一起确认。';
    if (egressCapabilityTitles.length) egressAnswer += ' 另记录到能力项：' + egressCapabilityTitles.join('、') + '。';
  } else if (persistence.risk.length) {
    egressAnswer = '有 ' + persistence.risk.length + ' 处高风险监听端口/持久化能力，具备主动外发条件。';
  } else if (persistence.watch.length) {
    egressAnswer = '没有发现外发组合；有 ' + persistence.watch.length + ' 处中低风险监听/持久化信号，需要确认。';
  } else if (egressCapabilityTitles.length) {
    egressAnswer = '未见高风险外联证据；能力项记录了' + egressCapabilityTitles.join('、') + '等 '
      + Math.max(egressCapability.length, persistenceCapability.length) + ' 条（能力不等于风险）。';
  } else if (sinkUnknown.length) {
    egressAnswer = '没有发现常驻端口、开机自启或“读凭据 + 非可信外联”的组合；但代码会向 ' + sinkUnknown.length + ' 个非可信域发请求。';
  } else {
    egressAnswer = '没有发现常驻端口、开机自启或“读凭据 + 非可信外联”的组合。';
  }

  // 没有被任何一题覆盖的高危发现必须显式提醒，不能让前五题看起来“全部清白”。
  if (other.risk.length) {
    const caveat = ' 另有 ' + other.risk.length + ' 条高危发现见「其他发现」。';
    if (!credentialRisk.length) credentialAnswer += caveat;
    if (!obfuscation.risk.length) obfAnswer += caveat;
    if (!download.risk.length) downloadAnswer += caveat;
    if (!egress.risk.length && !persistence.risk.length) egressAnswer += caveat;
  }

  const capabilityTitles: string[] = [...new Set<string>(capability.map((item) => item.title).filter(Boolean))];
  const capabilityAnswer = capability.length
    ? '记录到 ' + capability.length + ' 条能力/提示项（不计入风险分）：'
      + capabilityTitles.slice(0, 6).join('、') + (capabilityTitles.length > 6 ? ' 等' : '') + '。'
    : '没有记录到额外能力项。';

  const otherParts: string[] = [];
  if (other.risk.length) otherParts.push(other.risk.length + ' 条高风险');
  if (other.watch.length) otherParts.push(other.watch.length + ' 条中低风险');
  const otherAnswer = otherParts.length
    ? '前五题之外另有 ' + otherParts.join('、') + '发现（如 DSH、提示注入、供应链、完整性、来路或覆盖问题），请逐条核对。'
    : '没有五问之外的其他风险发现。';

  return {
    '数据发到哪': {
      answer: unknown.length
        ? '代码里出现 ' + unknown.length + ' 个非可信域名' + (sinkUnknown.length ? '，其中 ' + sinkUnknown.length + ' 个被网络调用直接使用' : '，多数只是字符串/配置') + '；共出现 ' + allDomains.length + ' 个域名。'
        : allDomains.length
          ? '代码里出现 ' + allDomains.length + ' 个域名，都在默认可信清单或属保留域名。'
          : '代码里没有发现网络地址。',
      evidence: unknown.slice(0, 8).map((item) => item.host + '（' + item.count + ' 次' + (item.sink ? '，网络调用' : '') + '）'),
    },
    '读不读账号/凭证': {
      answer: credentialAnswer,
      evidence: evidenceOf(credentialRisk.length ? credentialRisk : credentials.watch.length ? credentials.watch : credentialCapability),
    },
    '有没有加密/混淆': {
      answer: obfAnswer,
      evidence: evidenceOf(obfuscation.risk.length ? obfuscation.risk
        : obfuscation.watch.length ? obfuscation.watch : obfuscationCapability, 6),
    },
    '会不会偷偷下载': {
      answer: downloadAnswer,
      evidence: evidenceOf(download.risk.length ? download.risk
        : download.watch.length ? download.watch : downloadCapability, 6),
    },
    '会不会自己发东西': {
      answer: egressAnswer,
      evidence: evidenceOf(egress.risk.length ? egress.risk
        : egress.watch.length ? egress.watch
          : persistence.risk.length ? persistence.risk
            : persistence.watch.length ? persistence.watch
              : egressCapability.length ? egressCapability : persistenceCapability, 6),
    },
    '能力项': {
      answer: capabilityAnswer,
      evidence: evidenceOf(capability),
    },
    '其他发现': {
      answer: otherAnswer,
      evidence: evidenceOf(other.risk.length ? other.risk : other.watch),
    },
  };
}
