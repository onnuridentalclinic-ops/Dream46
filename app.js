/* 셀 출석·기도제목 — 완전 오프라인 독립형 앱 (외부 요청 0, 권한 0)
 *
 * 보안 구조
 *  - window.__CELL_BUNDLE__(bundle.js)에는 46개 셀 + 관리자 데이터가 각각
 *    PBKDF2-SHA256(솔트, 반복 횟수는 번들 메타: 전 46셀·관리자 600,000회) + AES-256-GCM 으로 암호화된 암호문만 들어 있다.(v21 — 입장·셀리더·개인·관리자 비밀번호 전부 숫자 4자리)
 *  - 비밀번호가 맞아 해당 번들이 복호화되기 전에는 명단·출석·기도제목이 메모리·DOM 어디에도 없다.
 *  - 일반 셀 세션은 자기 셀 번들만 복호화되며, 셀 전환·전체/중그룹 필터는 렌더되지 않는다.
 *  - 관리자 세션은 46셀 전체 번들을 복호화해 셀 전환·전체/현재 셀/중그룹 필터를 모두 쓴다.
 *  - 5회 연속 오답 → 5분 잠금(localStorage 유지), 세션 30일 만료, 로그아웃 시 메모리 초기화.
 *  - 새로 쓰는 출석·기도제목은 기기 localStorage에 저장. 기도제목 본문은 세션에서 받은
 *    셀별 dataKey로 AES-256-GCM 암호화해서 저장한다.
 *  - 카드형 셀 전용이던 3계층 보안을 v20에서 전 46셀 + 관리자에 동일 적용한다. 셀마다 prayer_lock(개별 비밀번호 래핑)이 있으면: 셀원마다 랜덤 memberKey를
 *    본인 전용 4자리 숫자 비밀번호(PBKDF2-SHA256, 600,000회)와 셀리더 전용 4자리 숫자 마스터 비밀번호로부터 독립 파생한
 *    leaderKey(전용 leaderSalt 16B + PBKDF2-SHA256 600,000회)로 이중 래핑해 번들 암호문 안에 두고,
 *    기도제목 본문은 memberKey로만 AES-256-GCM 암호화해 저장한다(v16, v20 전 셀 확장).
 *    셀 공통 입장 비밀번호(번들 복호화 키)만 아는 셀원은 번들 평문을 열어도 leaderKey를 파생할 수 없어
 *    memberKey·타인 기도제목을 복호화할 수 없다. 기본은 전원 잠김, 본인 비밀번호로 그 카드만,
 *    셀리더 전용 마스터 비밀번호로 그 셀원 전체를 연다.
 *  - 비밀번호 연속 오답은 UI 지수 백오프(3회 5초 → 4회 15초 → 5회 30초 → 6회+ 60초)로 입력을 잠시 막는다
 *    (로그인 게이트는 그에 더해 5회 오답부터 5분 잠금).
 *  - v19: 입장 게이트에 46셀 공개 선택 피커(cells_index.js — id·중그룹명·셀리더 이름만) 추가.
 *    선택한 셀의 암호문(bundle.cells[id])만 복호화 검증하고, '관리자 전체 보기'는 bundle.admin만 검증한다.
 *  - v20: 46개 셀 전체 + 관리자에 임현우 셀(v16~v19)의 UI·기능·3계층 보안을 동일 적용.
 *    모든 셀이 카드형 3탭(현황·출석·기도·관리), 출생연도 숨김, 다가오는 주일 기준, 중그룹 엘더 헤더,
 *    개별 기도제목 잠금(4자리 개인 / 4자리 셀리더)을 쓴다. 셀별 플래그가 없는 예전 데이터도 전 셀 동일 적용으로 읽는다.
 *  - v21: 편의성을 위해 전 458개 비밀번호(관리자 1·셀 입장 46·셀리더 46·셀원 개인 365)를 숫자 4자리로 교체.
 *    입력칸은 inputmode="numeric" maxlength="4" pattern="[0-9]*"로 휴대폰 숫자 키패드를 띄운다.
 *    개인은 '관리' 탭에서 본인 4자리 비밀번호를 바꿀 수 있고, 바꾼 번호는 이 기기 localStorage에만
 *    새 salt로 다시 래핑해 저장한다(memberKey는 그대로 → 기존 기도제목·셀리더 마스터 열람 유지).
 */
(function () {
  'use strict';

  var B = window.__CELL_BUNDLE__;
  var CELL_INDEX = window.__CELL_INDEX__ || [];
  var ITER = B.iter;
  var DAY = 86400000;
  var WEEK = 6048e5;
  var LOCK_MS = 5 * 60 * 1000;
  var MAX_FAIL = 5;
  var SESSION_MS = 30 * DAY;

  var K = {
    session: 'dc.v1.session',
    lock: 'dc.v1.lock',
    lastCell: 'dc.v1.lastCell',
    att: 'dc.v1.att.',
    prayers: 'dc.v1.prayers.',
    roster: 'dc.v1.roster.',
    unlockBackoff: 'dc.v1.unlockBackoff',
    pwOverride: 'dc.v1.pw_override.'
  };

  var STATUSES = [
    { v: 'present', label: '출석', short: '출' },
    { v: 'online', label: '온라인', short: '온' },
    { v: 'absent', label: '결석', short: '결' }
  ];
  var SCOPES = [
    { v: 'all', label: '전체' },
    { v: 'cell', label: '현재 셀' },
    { v: 'group', label: '중그룹' }
  ];
  var TABS = [
    { v: 'status', label: '현황', icon: 'chart' },
    { v: 'attendance', label: '출석', icon: 'clipboard' },
    { v: 'prayer', label: '기도', icon: 'heart' },
    { v: 'manage', label: '관리', icon: 'users' }
  ];
  // v20: 카드형 출석·통합 탭은 전 46셀 공통(관리자만 4탭 유지) — 출석·기도를 한 화면으로 합쳐 3개 탭(현황·출석·기도·관리)만 쓴다.
  function mergedTabEnabled() { return cardUiEnabled() && !S.isAdmin; }
  function tabsForUi() {
    if (mergedTabEnabled()) return [
      { v: 'status', label: '현황', icon: 'chart' },
      { v: 'combined', label: '출석·기도', icon: 'clipboard' },
      { v: 'manage', label: '관리', icon: 'users' }
    ];
    return TABS;
  }
  // 예전 탭 이름(기도/prayers 등)이나 해시가 남아 있어도 빈 화면 없이 맞는 탭으로 보낸다.
  function resolveTab(v) {
    if (mergedTabEnabled()) {
      if (v === 'status' || v === 'manage') return v;
      return 'combined';
    }
    if (v === 'prayers') return 'prayer';
    return (v === 'status' || v === 'prayer' || v === 'manage') ? v : 'attendance';
  }

  var ICONS = {
    chart: '<line x1="18" x2="18" y1="20" y2="10"/><line x1="12" x2="12" y1="20" y2="4"/><line x1="6" x2="6" y1="20" y2="14"/>',
    clipboard: '<rect width="8" height="4" x="8" y="2" rx="1" ry="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/><path d="m9 14 2 2 4-4"/>',
    heart: '<path d="M11 14h2a2 2 0 1 0 0-4h-3c-.6 0-1.1.2-1.4.6L3 16"/><path d="m7 20 1.6-1.4c.3-.4.8-.6 1.4-.6h4c1.1 0 2.1-.4 2.8-1.2l4.6-4.4a2 2 0 0 0-2.75-2.91l-4.2 3.9"/><path d="m2 15 6 6"/><path d="M19.5 8.5c.7-.7 1.5-1.6 1.5-2.7A2.73 2.73 0 0 0 16 4a2.78 2.78 0 0 0-5 1.8c0 1.2.8 2 1.5 2.8L16 12Z"/>',
    users: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
    'chevron-left': '<path d="m15 18-6-6 6-6"/>',
    'chevron-right': '<path d="m9 18 6-6-6-6"/>',
    'chevron-down': '<path d="m6 9 6 6 6-6"/>',
    'check-check': '<path d="M18 6 7 17l-5-5"/><path d="m22 10-7.5 7.5L13 17"/>',
    'rotate-ccw': '<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/>',
    copy: '<rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>',
    plus: '<path d="M5 12h14"/><path d="M12 5v14"/>',
    pencil: '<path d="M21.174 6.812a1 1 0 0 0-3.986-3.987L3.842 16.174a2 2 0 0 0-.5.83l-1.321 4.352a.5.5 0 0 0 .623.622l4.353-1.32a2 2 0 0 0 .83-.497z"/><path d="m15 5 4 4"/>',
    trash: '<path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/><line x1="10" x2="10" y1="11" y2="17"/><line x1="14" x2="14" y1="11" y2="17"/>',
    lock: '<rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
    eye: '<path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0"/><circle cx="12" cy="12" r="3"/>',
    'eye-off': '<path d="M2 2l20 20"/><path d="M6.71 6.71C4.42 8.14 2.86 10.13 2.06 11.65a1 1 0 0 0 0 .7C3.86 15.87 7.6 19 12 19c1.75 0 3.4-.5 4.87-1.37"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c4.4 0 8.14 3.13 9.94 6.65a1 1 0 0 1 0 .7c-.5.94-1.2 1.9-2.08 2.8"/><path d="M14.12 14.12a3 3 0 1 1-4.24-4.24"/>',
    check: '<path d="M20 6 9 17l-5-5"/>',
    share: '<path d="M12 15V4"/><path d="m8 7 4-4 4 4"/><path d="M8 11H6a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-7a2 2 0 0 0-2-2h-2"/>',
    logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" x2="9" y1="12" y2="12"/>',
    'arrow-left-right': '<path d="M8 3 4 7l4 4"/><path d="M4 7h16"/><path d="m16 21 4-4-4-4"/><path d="M20 17H4"/>',
    user: '<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>'
  };

  function ic(name, cls) {
    return '<svg class="ic' + (cls ? ' ' + cls : '') + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">' + (ICONS[name] || '') + '</svg>';
  }

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  /* ---------------- date helpers (Lovable src/lib/sunday.ts 와 동일 규칙) ---------------- */
  function recentSunday(d) {
    var t = new Date((d || new Date()).getTime() + 324e5);
    t.setUTCDate(t.getUTCDate() - t.getUTCDay());
    return t.toISOString().slice(0, 10);
  }
  function addWeeks(date, n) {
    return new Date(Date.parse(date) + n * WEEK).toISOString().slice(0, 10);
  }
  function relativeWeek(date, thisSunday) {
    var n = Math.round((Date.parse(date) - Date.parse(thisSunday)) / WEEK);
    if (n === 0) return '이번 주';
    if (n === -1) return '지난주';
    if (n === 1) return '다음 주';
    return n < 0 ? (-n) + '주 전' : n + '주 뒤';
  }
  function formatSunday(date) {
    return String(date).replace(/-/g, '.') + ' 주일';
  }
  function formatDay(iso) {
    return new Date(Date.parse(iso) + 324e5).toISOString().slice(0, 10).replace(/-/g, '.');
  }
  function formatWait(sec) {
    sec = Math.max(0, Math.ceil(sec));
    if (sec >= 60) {
      var m = Math.floor(sec / 60), s = sec % 60;
      return s === 0 ? m + '분' : m + '분 ' + s + '초';
    }
    return sec + '초';
  }

  /* ---------------- byte/base64 helpers ---------------- */
  var TE = new TextEncoder();
  var TD = new TextDecoder();
  function b64ToBuf(b64) {
    var bin = atob(b64);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function bufToB64(buf) {
    var bytes = new Uint8Array(buf);
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  function isB64(s) { return typeof s === 'string' && /^[A-Za-z0-9+/]+=*$/.test(s); }

  /* ---------------- storage ---------------- */
  function lsGet(key, fallback) {
    try {
      var v = localStorage.getItem(key);
      return v == null ? fallback : JSON.parse(v);
    } catch (e) { return fallback; }
  }
  function lsSet(key, val) {
    try { localStorage.setItem(key, JSON.stringify(val)); return true; }
    catch (e) { toast('저장하지 못했어요. 기기 저장소를 확인해 주세요.'); return false; }
  }
  function lsDel(key) { try { localStorage.removeItem(key); } catch (e) {} }

  /* ---------------- state ---------------- */
  var S = {
    session: null,
    isAdmin: false,
    cells: [],
    allMembers: [],
    dataKeys: {},
    cellId: null,
    cell: null,
    members: [],
    att: {},
    roster: {},
    prayers: [],
    prayersCache: {},
    tab: 'attendance',
    date: null,
    lastSunday: null,
    prayerDate: null,
    lastPrayerAnchor: null,
    scope: 'cell',
    memberFilter: null,
    showAnswered: false,
    editingMember: null,
    openDate: null,
    prayerLock: null,
    memberKeys: {},
    unlockSrc: {},
    leaderUnlocked: false
  };
  var gate = null;
  var gateTimer = null;
  var saveAttTimer = null;
  var sheetPayload = null;
  var unlockTimer = null;
  var cardPrayerTimers = {};
  var cardPrayerPending = {};

  /* ---------------- cell-logic 포팅 ---------------- */
  function isUnknownName(name) { return String(name == null ? '' : name).replace(/\?/g, '').trim() === ''; }
  // v20: 모든 셀에 동일 적용 — hide_year:false 가 명시되지 않은 셀은 이름 옆 출생연도 숫자를 표시하지 않는다.
  function hidesBirthYear() { return !!(S.cell && S.cell.hide_year !== false); }
  // 셀 번들에 group_display 가 있으면 상단 헤더는 그 표기를 그대로 쓴다.
  function groupHeaderLabel(cell) {
    return cell && cell.group_display ? cell.group_display : (cell.group_name + ' · ' + cell.id + '번');
  }
  // 보고서 문구에는 중그룹명을 쓴다(group_display 가 있으면 그 값).
  function groupReportLabel(cell) {
    return cell && cell.group_display ? cell.group_display : cell.group_name;
  }
  // v20: 모든 셀에 동일 적용 — prayer_weeks:false 가 명시되지 않은 셀은 기도 탭에 주일 주차 바·주일별 필터·기도제목 복사를 쓴다.
  function prayerWeeksEnabled() { return !!(S.cell && S.cell.prayer_weeks !== false); }
  // v20: 모든 셀에 동일 적용 — card_ui:false 가 명시되지 않은 셀은 출석 탭을 카드형 레이아웃으로 표시한다.
  function cardUiEnabled() { return !!(S.cell && S.cell.card_ui !== false); }
  // 그 셀의 명단에 얼굴 사진(avatar)이 하나라도 있으면 아바타 표시를 켠다(사진 없는 셀원은 기본 아이콘).
  function avatarsEnabled(cid) {
    var id = cid == null ? S.cellId : cid;
    for (var i = 0; i < S.allMembers.length; i++) {
      var m = S.allMembers[i];
      if (m.cell_id === id && m.avatar) return true;
    }
    return false;
  }
  // 셀원 얼굴 아바타. avatar 는 셀 암호문 안에만 있는 data:image/jpeg;base64 문자열이다.
  function avatarHTML(m, cls) {
    if (!m || !avatarsEnabled(m.cell_id)) return '';
    var extra = cls ? ' ' + cls : '';
    if (m.avatar) {
      return '<span aria-hidden="true" class="ava' + extra + '"><img src="' + esc(m.avatar) + '" alt="" decoding="async"></span>';
    }
    return '<span aria-hidden="true" class="ava ava-empty' + extra + '">' + ic('user', 'ava-ic') + '</span>';
  }
  function telHref(phone) { return String(phone || '').replace(/[^0-9+]/g, ''); }
  function newPrayerId() { return 'p' + Date.now() + Math.random().toString(36).slice(2, 8); }
  // v21: 비밀번호는 전부 숫자 4자리(0000~9999)다.
  function isFourDigits(v) { return /^\d{4}$/.test(String(v == null ? '' : v)); }
  // 다가오는 주일(오늘부터 가장 가까운 일요일, 일요일 당일이면 오늘).
  function upcomingSunday(d) {
    var t = new Date((d || new Date()).getTime() + 324e5);
    t.setUTCDate(t.getUTCDate() + ((7 - t.getUTCDay()) % 7));
    return t.toISOString().slice(0, 10);
  }
  // 출석 탭의 기준 주일. prayer_weeks 셀은 기도 탭과 똑같이 '다가오는 주일'을 쓴다.
  function attendanceSunday() {
    return prayerWeeksEnabled() ? upcomingSunday() : recentSunday();
  }
  // 기도제목의 주일: 저장된 week 값, 없으면(구버전·백업) 작성일 기준 그 주의 주일.
  function prayerWeekOf(p) {
    if (!p) return null;
    if (p.week) return p.week;
    if (p.created_at) {
      try { return recentSunday(new Date(p.created_at)); } catch (e) {}
    }
    return null;
  }
  function displayName(m) {
    if (!isUnknownName(m.name)) return m.name;
    return m.birth_year ? '이름 미확인(' + m.birth_year + ')' : '이름 미확인';
  }
  function parseMemberInput(rawName, rawYear) {
    var year = String(rawYear == null ? '' : rawYear).trim();
    if (year !== '' && !/^(\d{2}|(19|20)\d{2})$/.test(year)) return null;
    var birth_year = year === '' ? null : year.slice(-2);
    var unsure = String(rawName || '').indexOf('?') !== -1;
    var name = String(rawName || '').replace(/\?/g, '').trim() || '?';
    return { name: name, birth_year: birth_year, needs_check: unsure || name === '?' || birth_year === null };
  }
  function percent(count, total) { return total === 0 ? 0 : Math.round((count / total) * 100); }
  function membersForAttendance(members, attMap) {
    return members.filter(function (m) { return !m.is_resting || (attMap[m.id] && attMap[m.id].s); });
  }
  function nextStatus(current, pressed) { return current === pressed ? null : pressed; }
  function tallyAttendance(members, attMap) {
    var roster = membersForAttendance(members, attMap);
    function count(st) { return roster.filter(function (m) { return attMap[m.id] && attMap[m.id].s === st; }).length; }
    var present = count('present'), online = count('online'), absent = count('absent');
    var total = roster.length;
    return { present: present, online: online, absent: absent, undecided: total - present - online - absent, total: total, rate: percent(present, total) };
  }
  function tallyPrayers(prayers) {
    var written = prayers.filter(function (p) { return prayerHasText(p); });
    var answered = written.filter(function (p) { return p.status === 'answered'; }).length;
    return { ongoing: written.length - answered, answered: answered };
  }
  function cellsInScope(scope, base, cells) {
    if (scope === 'all') return null;
    if (scope === 'cell') return [base.id];
    return cells.filter(function (c) { return c.group_name === base.group_name; }).map(function (c) { return c.id; });
  }
  function prayerBlock(name, prayer) {
    var mark = (prayer.urgent ? ' [긴급]' : '') + (prayer.status === 'answered' ? ' [응답]' : '');
    return '\u25A0 ' + name + mark + '\n' + prayer.content.trim();
  }
  function attendanceReport(cell, date, members, attMap) {
    var roster = membersForAttendance(members, attMap);
    var t = tallyAttendance(members, attMap);
    function names(status) {
      var arr = roster.filter(function (m) { return (attMap[m.id] && attMap[m.id].s || null) === status; }).map(function (m) {
        var reason = status === 'absent' ? String((attMap[m.id] && attMap[m.id].r) || '').trim() : '';
        return reason ? displayName(m) + '(' + reason + ')' : displayName(m);
      });
      return arr.join(', ') || '없음';
    }
    var lines = [
      '[출석] ' + formatSunday(date),
      groupReportLabel(cell) + ' / ' + cell.leader_name + ' 셀',
      '출석 ' + t.present + ' / ' + t.total + '명 (' + t.rate + '%)',
      '',
      '출석 ' + t.present + '명: ' + names('present'),
      '온라인 ' + t.online + '명: ' + names('online'),
      '결석 ' + t.absent + '명: ' + names('absent')
    ];
    if (t.undecided > 0) lines.push('미정 ' + t.undecided + '명: ' + names(null));
    return lines.join('\n');
  }
  function prayerReport(cell, date, members, prayers) {
    var blocks = [];
    members.forEach(function (m) {
      prayers.filter(function (p) { return p.member_id === m.id && isPrayerReadable(p) && p.content && p.content.trim(); })
        .forEach(function (p) { blocks.push(prayerBlock(displayName(m), p)); });
    });
    var head = '[기도제목] ' + formatSunday(date) + '\n' + groupReportLabel(cell) + ' / ' + cell.leader_name + ' 셀';
    return [head].concat(blocks.length ? blocks : ['입력된 기도제목이 없습니다.']).join('\n\n');
  }
  function prayerListReport(title, prayers) {
    return ['[기도제목] ' + title].concat(prayers.map(function (p) { return prayerBlock(prayerName(p), p); })).join('\n\n');
  }
  // v18: '현황 → 날짜별 기록' 보고서. 개별 잠금 셀이 셀리더 전체 열기 상태가 아니면 기도제목 본문을 절대 넣지 않는다.
  //  (본인 비밀번호로 자기 카드만 연 상태에서도 날짜별 기록에는 [출석]만 + 잠금 안내 한 줄)
  var LOCKED_PRAYER_NOTICE = '[기도제목] 🔒 셀리더 비밀번호를 입력하면 볼 수 있어요.';
  function dateReportText(date, forDisplay) {
    var attMap = S.att[date] || {};
    var base = attendanceReport(S.cell, date, S.members, attMap);
    if (prayerCopyLocked()) {
      return forDisplay ? (base + '\n\n' + LOCKED_PRAYER_NOTICE) : base;
    }
    var weekPrayers = (S.prayers || []).filter(function (p) { return prayerWeekOf(p) === date && p.cell_id === S.cellId; });
    return base + '\n\n' + prayerReport(S.cell, date, S.members, weekPrayers);
  }

  /* ---------------- crypto ---------------- */
  // 반복 횟수는 엔트리/래핑마다 번들 메타(iter)를 따른다. 없으면 전역 기본값(B.iter).
  async function deriveBits(password, saltB64, iter) {
    var base = await crypto.subtle.importKey('raw', TE.encode(password), 'PBKDF2', false, ['deriveBits']);
    return crypto.subtle.deriveBits({ name: 'PBKDF2', salt: b64ToBuf(saltB64), iterations: (iter || ITER), hash: 'SHA-256' }, base, 256);
  }
  async function decryptEntry(bits, entry) {
    var key = await crypto.subtle.importKey('raw', bits, { name: 'AES-GCM' }, false, ['decrypt']);
    var pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64ToBuf(entry.i) }, key, b64ToBuf(entry.c));
    return TD.decode(pt);
  }
  async function attempt(password, kind, id, entry) {
    var bits = await deriveBits(password, entry.s, entry.iter);
    var text = await decryptEntry(bits, entry);
    return { kind: kind, id: id, bits: bits, text: text };
  }
  // v19: 게이트에서 고른 셀(또는 관리자)의 암호문 하나만 복호화 검증한다.
  async function attemptSelected(password, sel) {
    var res;
    if (sel === 'admin') {
      res = await attempt(password, 'admin', null, B.admin);
      res.plain = JSON.parse(res.text);
      if (res.plain.t !== 'admin') throw new Error('kind');
      return res;
    }
    var id = Number(sel);
    var entry = B.cells[String(id)];
    if (!entry) throw new Error('cell');
    res = await attempt(password, 'cell', id, entry);
    res.plain = JSON.parse(res.text);
    if (res.plain.t !== 'cell' || !res.plain.cell || res.plain.cell.id !== id) throw new Error('kind');
    return res;
  }

  async function dataKeyFor(cellId) {
    var b64 = S.dataKeys[String(cellId)];
    if (!b64) throw new Error('no key');
    return crypto.subtle.importKey('raw', b64ToBuf(b64), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  }
  async function encPrayer(cellId, text) {
    var key = await dataKeyFor(cellId);
    var iv = crypto.getRandomValues(new Uint8Array(12));
    var ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, TE.encode(text));
    return 'v1:' + bufToB64(iv) + ':' + bufToB64(ct);
  }
  async function decPrayer(cellId, stored) {
    if (typeof stored !== 'string') return '';
    if (stored.indexOf('m1:') === 0) return ''; // 셀원별 키(m1)로 암호화된 레코드는 dataKey로 풀 수 없다
    if (stored.indexOf('v1:') !== 0) return stored;
    var parts = stored.split(':');
    var key = await dataKeyFor(cellId);
    var pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64ToBuf(parts[1]) }, key, b64ToBuf(parts[2]));
    return TD.decode(pt);
  }
  // v12: 셀원별 memberKey로 기도제목을 암호화/복호화한다(m1: iv: ct).
  async function encWithMemberKey(key, text) {
    var iv = crypto.getRandomValues(new Uint8Array(12));
    var ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, TE.encode(text));
    return 'm1:' + bufToB64(iv) + ':' + bufToB64(ct);
  }
  async function decWithMemberKey(key, stored) {
    if (typeof stored !== 'string' || stored.indexOf('m1:') !== 0) return '';
    var parts = stored.split(':');
    var pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64ToBuf(parts[1]) }, key, b64ToBuf(parts[2]));
    return TD.decode(pt);
  }
  // 셀원별 개별 잠금이 켜진 셀인지(번들에 prayer_lock 이 있는 경우 — v20부터 전 46셀 공통).
  function prayerLockEnabled() {
    return !!(S.prayerLock && S.prayerLock.v === 1 && !S.isAdmin && S.cell);
  }
  // 전체 기도제목 복사는 셀리더 전체 열기(마스터 재인증) 상태에서만 가능하다.
  function prayerCopyLocked() {
    return prayerLockEnabled() && !S.leaderUnlocked;
  }
  function memberOfCell(memberId) {
    for (var i = 0; i < S.members.length; i++) if (S.members[i].id === memberId) return S.members[i];
    return null;
  }
  function memberWrapOf(memberId) {
    var m = memberOfCell(memberId);
    return m && m.prayer_key_wrap ? m.prayer_key_wrap : null;
  }
  // v21: 이 기기에서 바꾼 개인 비밀번호(localStorage 오버라이드, dc.v1.pw_override.{셀}.{셀원}).
  //  새 독립 salt 16B + PBKDF2-SHA256 600,000회로 memberKey(32B)를 AES-256-GCM 래핑한 값만 둔다(평문 없음).
  function pwOverrideKey(cid, memberId) { return K.pwOverride + cid + '.' + memberId; }
  function readPwOverride(memberId) {
    if (!S.cellId) return null;
    var o = lsGet(pwOverrideKey(S.cellId, memberId), null);
    if (!o || typeof o !== 'object' || o.v !== 1) return null;
    if (!isB64(o.s) || !isB64(o.i) || !isB64(o.c)) return null;
    return o;
  }
  function hasPwOverride(memberId) { return !!readPwOverride(memberId); }
  // 이 기기에서 바꾼 비밀번호가 있으면 그 래핑을, 없으면 번들의 처음 래핑을 쓴다.
  //  어느 쪽이든 같은 memberKey를 풀어 주므로 기존 기도제목(m1:...) 암호문은 그대로 복호화된다.
  function effectivePinWrapOf(memberId) {
    var o = readPwOverride(memberId);
    if (o) return { s: o.s, i: o.i, c: o.c, iter: o.iter || (S.prayerLock && S.prayerLock.iter) || ITER };
    var wrap = memberWrapOf(memberId);
    return wrap && wrap.pin ? wrap.pin : null;
  }
  function isPrayerReadable(p) {
    if (!prayerLockEnabled()) return true;
    if (p.cell_id !== S.cellId) return true;
    return !!S.memberKeys[p.member_id];
  }
  // 잠긴 레코드는 암호문 존재 여부로만 내용 유무를 센다(평문은 메모리에도 두지 않음).
  function prayerHasText(p) {
    if (!isPrayerReadable(p)) return !!p.enc;
    return !!(p.content && String(p.content).trim());
  }
  // 본인 4자리 비밀번호 → PBKDF2(pin.iter) → wrap_pin 해제 → memberKey(32B). 틀리면 null.
  //  이 기기에서 비밀번호를 바꾼 기록이 있으면 그 오버라이드 래핑으로 검증한다.
  async function verifyPinForMemberKey(memberId, pin) {
    var wrap = effectivePinWrapOf(memberId);
    if (!wrap) return null;
    var iter = wrap.iter || (S.prayerLock && S.prayerLock.iter) || ITER;
    var bits;
    try { bits = await deriveBits(pin, wrap.s, iter); } catch (e) { return null; }
    var raw;
    try {
      var k = await crypto.subtle.importKey('raw', bits, { name: 'AES-GCM' }, false, ['decrypt']);
      raw = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64ToBuf(wrap.i) }, k, b64ToBuf(wrap.c));
    } catch (e) { return null; }
    return new Uint8Array(raw);
  }
  async function unlockMemberWithPin(memberId, pin) {
    var raw = await verifyPinForMemberKey(memberId, pin);
    if (!raw || raw.length !== 32) return false;
    try {
      S.memberKeys[memberId] = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
      S.unlockSrc[memberId] = 'pin';
    } catch (e) { return false; }
    await decryptRecordsForMember(memberId);
    return true;
  }
  // v16: 셀리더 전용 마스터 비밀번호 → 독립 leaderKey 도출.
  //  셀 번들 입장 비밀번호(①)나 번들 평문의 dataKey와는 완전히 다른 전용 leaderSalt + PBKDF2-SHA256 600,000회.
  async function deriveLeaderBits(pw) {
    var pl = S.prayerLock;
    if (!pl || !pl.leader_salt) throw new Error('no leader salt');
    return deriveBits(pw, pl.leader_salt, pl.leader_iter || pl.iter || ITER);
  }
  // 셀리더 전용 마스터 비밀번호 재확인 — leader_check 토큰은 오직 leaderKey로만 복호화·검증한다.
  //  셀 공통 입장 비밀번호(①)를 넣으면 leader_check가 풀리지 않아 null을 돌려준다.
  async function verifyLeaderPassword(pw) {
    var lc = S.prayerLock && S.prayerLock.leader_check;
    if (!lc) return null;
    try {
      var bits = await deriveLeaderBits(pw);
      var k = await crypto.subtle.importKey('raw', bits, { name: 'AES-GCM' }, false, ['decrypt']);
      var pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64ToBuf(lc.i) }, k, b64ToBuf(lc.c));
      var tok = TD.decode(pt);
      return (tok === 'cell2-leader-ok-v16' || tok === 'cell-leader-ok-v20' || tok === 'cell-leader-ok-v21') ? bits : null;
    } catch (e) { return null; }
  }
  // 셀리더 전용 마스터 비밀번호 확인 후 leaderKey로만 그 셀원 전체의 wrap_leader를 풀어 전체 memberKey를 메모리에 올린다.
  async function unlockAllWithLeader(pw) {
    var leaderBits = await verifyLeaderPassword(pw);
    if (!leaderBits) return false;
    var lk;
    try { lk = await crypto.subtle.importKey('raw', leaderBits, { name: 'AES-GCM' }, false, ['decrypt']); } catch (e) { return false; }
    var opened = 0;
    for (var i = 0; i < S.members.length; i++) {
      var m = S.members[i];
      var wrap = m.prayer_key_wrap;
      if (!wrap || !wrap.leader) continue;
      try {
        var raw = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64ToBuf(wrap.leader.i) }, lk, b64ToBuf(wrap.leader.c));
        S.memberKeys[m.id] = await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
        S.unlockSrc[m.id] = 'leader';
        opened += 1;
      } catch (e) {}
    }
    if (!opened) return false;
    for (var j = 0; j < S.members.length; j++) {
      if (S.memberKeys[S.members[j].id]) await decryptRecordsForMember(S.members[j].id);
    }
    S.leaderUnlocked = true;
    return true;
  }

  /* ---------------- data access ---------------- */
  function getMembers(cid) {
    var base = S.allMembers.filter(function (m) { return m.cell_id === cid; }).sort(function (a, b) { return a.sort_order - b.sort_order; });
    var ov = (cid === S.cellId) ? S.roster : lsGet(K.roster + cid, {});
    var hide = !!(cellOf(cid) && cellOf(cid).hide_year !== false);
    return base.map(function (m) {
      var out = ov && ov[m.id] ? Object.assign({}, m, ov[m.id]) : Object.assign({}, m);
      if (hide) out.birth_year = null;
      return out;
    });
  }
  function findMember(cellId, memberId) {
    var list = (cellId === S.cellId) ? S.members : getMembers(cellId);
    for (var i = 0; i < list.length; i++) if (list[i].id === memberId) return list[i];
    return null;
  }
  function cellOf(cellId) {
    for (var i = 0; i < S.cells.length; i++) if (S.cells[i].id === cellId) return S.cells[i];
    return null;
  }
  function prayerName(p) {
    var m = findMember(p.cell_id, p.member_id);
    return m ? displayName(m) : '이름 미확인';
  }
  function findPrayerById(id) {
    var keys = Object.keys(S.prayersCache);
    for (var i = 0; i < keys.length; i++) {
      var list = S.prayersCache[keys[i]] || [];
      for (var j = 0; j < list.length; j++) if (list[j].id === id) return list[j];
    }
    return null;
  }
  async function ensureCellPrayers(cid) {
    if (S.prayersCache[cid]) return S.prayersCache[cid];
    var raw = lsGet(K.prayers + cid, []);
    if (!Array.isArray(raw)) raw = [];
    var perMember = prayerLockEnabled() && cid === S.cellId;
    var list = [];
    for (var i = 0; i < raw.length; i++) {
      var r = raw[i];
      if (!r || typeof r !== 'object' || !r.id) continue;
      var content = '';
      try {
        if (perMember) {
          // 잠긴 셀: 지금 해제된 멤버의 레코드만 복호화한다. 나머지는 content '' 로 잠긴 채 둔다.
          var key = S.memberKeys[r.m];
          var encStr = (typeof r.c === 'string') ? r.c : '';
          if (key && encStr) {
            if (encStr.indexOf('m1:') === 0) content = await decWithMemberKey(key, encStr);
            else if (encStr.indexOf('v1:') === 0) content = await decPrayer(cid, encStr);
            else content = encStr;
          }
        } else {
          content = await decPrayer(cid, r.c);
        }
      } catch (e) { content = ''; }
      list.push({
        id: String(r.id), cell_id: cid, member_id: r.m,
        status: r.s === 'answered' ? 'answered' : 'ongoing',
        week: r.d || null, created_at: r.t || new Date().toISOString(),
        enc: r.c, content: content, urgent: !!r.u
      });
    }
    list.sort(function (a, b) { return a.created_at < b.created_at ? 1 : (a.created_at > b.created_at ? -1 : 0); });
    S.prayersCache[cid] = list;
    if (perMember) {
      var unlockedIds = Object.keys(S.memberKeys);
      for (var k = 0; k < unlockedIds.length; k++) await decryptRecordsForMember(unlockedIds[k]);
    }
    return list;
  }
  // 해제된 멤버의 기도제목을 memberKey로 복호화하고, 구 공통키(v1)/평문 레코드는 멤버 키(m1)로 마이그레이션한다.
  async function decryptRecordsForMember(memberId) {
    var key = S.memberKeys[memberId];
    if (!key) return;
    var cid = S.cellId;
    var list = S.prayersCache[cid] || [];
    var changed = false;
    for (var i = 0; i < list.length; i++) {
      var p = list[i];
      if (p.member_id !== memberId) continue;
      var encStr = (typeof p.enc === 'string') ? p.enc : '';
      if (!encStr) { p.content = ''; continue; }
      if (encStr.indexOf('m1:') === 0) {
        try { p.content = await decWithMemberKey(key, encStr); } catch (e) { p.content = ''; }
        continue;
      }
      var legacy = '';
      try { legacy = encStr.indexOf('v1:') === 0 ? await decPrayer(cid, encStr) : encStr; } catch (e) { legacy = ''; }
      p.content = legacy;
      try { p.enc = legacy ? await encWithMemberKey(key, legacy) : ''; changed = true; } catch (e) {}
    }
    if (changed) saveCellPrayers(cid);
  }
  function encPrayerFor(memberId, text) {
    if (!prayerLockEnabled()) return encPrayer(S.cellId, text);
    var key = S.memberKeys[memberId];
    if (!key) return Promise.reject(new Error('locked'));
    if (!String(text == null ? '' : text).trim()) return Promise.resolve('');
    return encWithMemberKey(key, text);
  }
  function purgeMemberContent(memberId) {
    var list = S.prayersCache[S.cellId] || [];
    for (var i = 0; i < list.length; i++) if (list[i].member_id === memberId) list[i].content = '';
  }
  function saveCellPrayers(cid) {
    var list = S.prayersCache[cid] || [];
    var raw = list.map(function (p) { return { id: p.id, m: p.member_id, s: p.status, d: p.week, c: p.enc, t: p.created_at, u: p.urgent ? 1 : 0 }; });
    lsSet(K.prayers + cid, raw);
  }
  function saveAttendance() { lsSet(K.att + S.cellId, S.att); }

  function scopeCellIds() {
    if (!S.isAdmin) return [S.cellId];
    var ids = cellsInScope(S.scope, S.cell, S.cells);
    return ids == null ? S.cells.map(function (c) { return c.id; }) : ids;
  }
  async function loadScopeIfNeeded() {
    if (S.tab !== 'prayer' && S.tab !== 'combined') return;
    var ids = scopeCellIds();
    await Promise.all(ids.map(function (id) { return ensureCellPrayers(id); }));
  }
  async function afterChange() {
    await loadScopeIfNeeded();
    S.prayers = S.prayersCache[S.cellId] || [];
    render();
  }

  /* ---------------- session / cell ---------------- */
  function applyPlain(plain, session) {
    S.session = session;
    S.isAdmin = plain.t === 'admin';
    S.prayerLock = (!S.isAdmin && plain.prayer_lock && plain.prayer_lock.v === 1) ? plain.prayer_lock : null;
    S.memberKeys = {};
    S.unlockSrc = {};
    S.leaderUnlocked = false;
    if (S.isAdmin) {
      S.cells = plain.cells;
      S.allMembers = plain.members;
      S.dataKeys = plain.dataKeys || {};
      var cid = Number(lsGet(K.lastCell, 2)) || 2;
      if (!S.cells.some(function (c) { return c.id === cid; })) cid = 2;
      S.cellId = cid;
    } else {
      S.cells = [plain.cell];
      S.allMembers = plain.members;
      S.dataKeys = {};
      S.dataKeys[String(plain.cell.id)] = plain.dataKey;
      S.cellId = plain.cell.id;
    }
    S.tab = 'attendance';
    S.scope = 'cell';
    S.date = recentSunday();
    S.lastSunday = S.date;
    S.prayerDate = upcomingSunday();
    S.lastPrayerAnchor = S.prayerDate;
    S.memberFilter = null;
    S.showAnswered = false;
    S.editingMember = null;
    S.openDate = null;
    S.prayersCache = {};
    S.att = {};
    S.roster = {};
    S.prayers = [];
    S.members = [];
    S.cell = null;
  }

  async function openCell(cid) {
    var prevCell = S.cell;
    var prevDate = S.date;
    S.memberKeys = {};
    S.unlockSrc = {};
    S.leaderUnlocked = false;
    S.cellId = cid;
    S.cell = cellOf(cid);
    S.tab = resolveTab(S.tab);
    S.roster = lsGet(K.roster + cid, {});
    if (!S.roster || typeof S.roster !== 'object') S.roster = {};
    S.members = getMembers(cid);
    var att = lsGet(K.att + cid, {});
    S.att = (att && typeof att === 'object' && !Array.isArray(att)) ? att : {};
    S.memberFilter = null;
    S.showAnswered = false;
    S.editingMember = null;
    S.openDate = null;
    S.prayerDate = upcomingSunday();
    S.lastPrayerAnchor = S.prayerDate;
    // prayer_weeks 셀은 출석 탭 기본 주일도 기도 탭과 같은 '다가오는 주일'로 맞춘다.
    if (prayerWeeksEnabled()) {
      S.date = S.prayerDate;
      S.lastSunday = S.date;
    } else if (prevCell && prevCell.prayer_weeks && prevDate === upcomingSunday()) {
      // 다른 셀로 바꿀 때는 그 셀의 기존 기본값(최근 지난 주일)으로 되돌린다.
      S.date = recentSunday();
      S.lastSunday = S.date;
    }
    await ensureCellPrayers(cid);
    S.prayers = S.prayersCache[cid] || [];
    if (S.isAdmin) lsSet(K.lastCell, cid);
  }

  async function openSession(plain, session) {
    applyPlain(plain, session);
    await openCell(S.cellId);
    applyInitialTabFromLocation();
    render();
  }

  // URL 해시나 예전 버전이 localStorage에 남긴 마지막 탭('prayers' 등)을 안전하게 흡수한다.
  function applyInitialTabFromLocation() {
    var h = '';
    try { h = decodeURIComponent(String(location.hash || '')).replace(/^#\/?/, '').trim().toLowerCase(); } catch (e) { h = ''; }
    if (!h) {
      var legacy = lsGet('dc.v1.tab', null) || lsGet('dc.v1.lastTab', null);
      if (typeof legacy === 'string') h = legacy.trim().toLowerCase();
    }
    if (!h) return;
    if (h === '기도' || h === 'prayer' || h === 'prayers' || h === 'prayer-tab') S.tab = 'prayer';
    else if (h === '출석' || h === 'attendance') S.tab = 'attendance';
    else if (h === 'status' || h === '현황') S.tab = 'status';
    else if (h === 'manage' || h === '관리') S.tab = 'manage';
    else if (h === 'combined' || h === '출석·기도' || h === '출석 기도' || h === '출석기도') S.tab = 'combined';
    S.tab = resolveTab(S.tab);
  }

  function logout(expired) {
    lsDel(K.session);
    S.session = null; S.isAdmin = false; S.cells = []; S.allMembers = []; S.cell = null; S.cellId = null;
    S.members = []; S.att = {}; S.roster = {}; S.prayers = []; S.prayersCache = {}; S.dataKeys = {};
    S.prayerLock = null; S.memberKeys = {}; S.unlockSrc = {}; S.leaderUnlocked = false;
    S.memberFilter = null; S.scope = 'cell'; S.showAnswered = false; S.editingMember = null; S.openDate = null; S.tab = 'attendance';
    closeSheet();
    render();
    if (expired) toast('세션이 만료되었어요. 비밀번호를 다시 입력해 주세요.');
  }

  /* ---------------- toast & sheet ---------------- */
  function toast(msg) {
    var box = document.getElementById('toasts');
    if (!box) return;
    var el = document.createElement('div');
    el.className = 'toast';
    el.textContent = msg;
    box.appendChild(el);
    setTimeout(function () {
      el.classList.add('out');
      setTimeout(function () { if (el.parentNode) el.parentNode.removeChild(el); }, 260);
    }, 2600);
  }

  function openSheet(opts) {
    var root = document.getElementById('sheet-root');
    root.innerHTML = '<div class="overlay" data-act="sheet-overlay"></div>' +
      '<div class="sheet' + (opts.tall ? ' sheet-tall' : '') + '" role="dialog" aria-modal="true" aria-label="' + esc(opts.title) + '">' +
      '<h2 class="sheet-title">' + esc(opts.title) + '</h2>' + opts.html + '</div>';
    document.body.classList.add('sheet-open');
  }
  function closeSheet() {
    var root = document.getElementById('sheet-root');
    if (root) root.innerHTML = '';
    document.body.classList.remove('sheet-open');
    sheetPayload = null;
    stopUnlockTimer();
  }
  function openConfirm(req) {
    sheetPayload = req;
    openSheet({
      title: req.title,
      html: '<p class="sheet-desc">' + esc(req.description || '') + '</p>' +
        '<div class="sheet-actions">' +
        '<button type="button" class="btn btn-secondary" data-act="confirm-no">취소</button>' +
        '<button type="button" class="btn ' + (req.destructive ? 'btn-destructive' : 'btn-primary') + '" data-act="confirm-yes">' + esc(req.confirmLabel || '확인') + '</button>' +
        '</div>'
    });
  }

  /* ---------------- clipboard ---------------- */
  function openCopySheet(text) {
    openSheet({
      title: '복사할 내용',
      tall: false,
      html: '<p class="sheet-desc">아래 내용을 길게 눌러 전체 선택한 뒤 복사해 주세요.</p>' +
        '<textarea class="input code" id="copyText" readonly>' + esc(text) + '</textarea>' +
        '<div class="sheet-actions"><button type="button" class="btn btn-primary btn-block" style="grid-column:1/-1" data-act="sheet-close">닫기</button></div>'
    });
    var ta = document.getElementById('copyText');
    if (ta) { setTimeout(function () { ta.focus(); ta.select(); }, 60); }
  }
  async function copyText(text) {
    text = String(text);
    try {
      if (window.AndroidClip && typeof window.AndroidClip.copy === 'function') {
        if (window.AndroidClip.copy(text)) return true;
      }
    } catch (e) {}
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (e) {}
    try {
      var ta = document.createElement('textarea');
      ta.value = text; ta.setAttribute('readonly', '');
      ta.style.position = 'fixed'; ta.style.top = '-1000px'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select();
      var ok = document.execCommand('copy');
      document.body.removeChild(ta);
      if (ok) return true;
    } catch (e) {}
    openCopySheet(text);
    return false;
  }

  /* ======================================================================
   *  PASSWORD GATE
   * ====================================================================== */
  function lockSnapshot() {
    var lk = lsGet(K.lock, { n: 0, until: 0 });
    if (!lk || typeof lk !== 'object') lk = { n: 0, until: 0 };
    // 잠금이 풀려도 연속 오답 횟수(n)는 유지한다(3회 5초 → 4회 15초 → 5회 5분 잠금).
    if (lk.until && lk.until <= Date.now()) { lk.until = 0; lsSet(K.lock, lk); }
    return lk;
  }
  function gateMessage() {
    var lk = lockSnapshot();
    var ms = lk.until - Date.now();
    if (ms > 0) {
      if (ms > 60000) return '여러 번 틀려서 잠시 잠겼어요. ' + formatWait(ms / 1000) + ' 뒤에 다시 입력해 주세요.';
      return '비밀번호를 여러 번 틀렸어요. ' + formatWait(ms / 1000) + ' 뒤에 다시 시도해 주세요.';
    }
    if (gate && gate.left != null) return '비밀번호가 맞지 않아요. ' + gate.left + '번 더 틀리면 5분 동안 잠겨요.';
    return '';
  }
  function stopGateTimer() {
    if (gateTimer) { clearInterval(gateTimer); gateTimer = null; }
  }
  function startGateTimer() {
    if (gateTimer) return;
    gateTimer = setInterval(function () {
      if (!gate) { stopGateTimer(); return; }
      var lk = lockSnapshot();
      if (lk.until > Date.now()) { updateGateUI(); return; }
      stopGateTimer();
      gate.left = null;
      updateGateUI();
    }, 250);
  }
  function gateSelectionText(sel) {
    if (sel === 'admin') return '관리자 전체 보기';
    if (sel == null) return '';
    for (var i = 0; i < CELL_INDEX.length; i++) {
      if (CELL_INDEX[i].id === sel) return CELL_INDEX[i].group_name + ' 중그룹 · ' + CELL_INDEX[i].leader_name + ' 셀';
    }
    return '';
  }
  function updateGateUI() {
    if (!gate) return;
    var input = document.getElementById('pw');
    var submit = document.getElementById('pwSubmit');
    var msg = document.getElementById('pw-msg');
    if (!input || !submit || !msg) return;
    var cellText = document.getElementById('cellFieldText');
    if (cellText) {
      var label = gateSelectionText(gate.selected);
      cellText.textContent = label || '셀 선택';
      cellText.className = 'cell-field-text' + (label ? '' : ' is-placeholder');
    }
    var pwLabel = document.getElementById('pwLabel');
    if (pwLabel) pwLabel.textContent = gate.selected === 'admin' ? '관리자 비밀번호' : '셀 공통 입장 비밀번호';
    var lk = lockSnapshot();
    var locked = lk.until > Date.now();
    var text = gateMessage();
    if (!text && !gate.selected) {
      msg.textContent = '셀을 먼저 선택해 주세요.';
      msg.className = 'gate-msg is-hint';
    } else {
      msg.textContent = text;
      msg.className = 'gate-msg';
    }
    var bad = locked || gate.left != null;
    input.setAttribute('aria-invalid', bad ? 'true' : 'false');
    input.disabled = locked || gate.busy;
    submit.disabled = locked || gate.busy || !isFourDigits(input.value) || !gate.selected;
    submit.textContent = gate.busy ? '확인 중…' : '들어가기';
    if (locked) startGateTimer();
  }
  /* v19: 입장 게이트 셀 선택 피커(중그룹별 46셀 + 검색 + 관리자 전체 보기) */
  function gateGroups() {
    var gs = [];
    CELL_INDEX.forEach(function (c) { if (gs.indexOf(c.group_name) === -1) gs.push(c.group_name); });
    return gs;
  }
  function gatePickerListHTML(q) {
    var norm = function (s) { return String(s == null ? '' : s).replace(/\s+/g, '').toLowerCase(); };
    var qq = norm(q);
    var out = '';
    var shown = 0;
    gateGroups().forEach(function (g) {
      var hits = CELL_INDEX.filter(function (c) {
        if (c.group_name !== g) return false;
        if (!qq) return true;
        return norm(c.leader_name + '셀' + c.group_name + '중그룹' + c.id + '번').indexOf(qq) !== -1;
      });
      if (!hits.length) return;
      out += '<p class="picker-group">' + esc(g) + ' 중그룹</p>';
      hits.forEach(function (c) {
        var sel = gate && gate.selected === c.id;
        shown++;
        out += '<button type="button" class="picker-item' + (sel ? ' is-selected' : '') + '" data-act="gate-pick-cell" data-cell="' + c.id + '">' +
          '<span class="picker-name">' + esc(c.leader_name) + ' 셀</span>' +
          '<span class="picker-sub">' + esc(c.group_name) + ' 중그룹</span>' +
          (sel ? ic('check') : '') + '</button>';
      });
    });
    return shown ? out : '<p class="cell-empty">검색 결과가 없어요. 이름을 다시 확인해 주세요.</p>';
  }
  function openGatePicker() {
    if (!gate || gate.busy) return;
    var adminSel = gate.selected === 'admin';
    openSheet({
      title: '셀 선택',
      tall: true,
      html: '<div class="cellpicker">' +
        '<div class="cellpicker-search">' +
          '<input id="cellSearch" class="input" type="search" inputmode="search" enterkeyhint="search" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" placeholder="셀 이름 · 중그룹 검색" aria-label="셀 검색">' +
        '</div>' +
        '<div id="cellList" class="cellpicker-list">' + gatePickerListHTML('') + '</div>' +
        '<button type="button" class="cellpicker-admin' + (adminSel ? ' is-selected' : '') + '" data-act="gate-pick-admin">' +
          '<span class="cellpicker-admin-main">' + ic('lock') + '관리자 전체 보기</span>' +
          '<span class="cellpicker-admin-sub">46개 셀 전체 관리' + (adminSel ? ' · 선택됨' : '') + '</span>' +
        '</button>' +
      '</div>'
    });
    var list = document.getElementById('cellList');
    if (list && gate.selected != null) {
      var selEl = list.querySelector('.is-selected');
      if (selEl && selEl.scrollIntoView) { try { selEl.scrollIntoView({ block: 'center' }); } catch (e) {} }
    }
  }
  function selectGateCell(sel) {
    if (!gate) return;
    if (sel !== 'admin') {
      sel = Number(sel);
      if (!CELL_INDEX.some(function (c) { return c.id === sel; })) return;
    }
    gate.selected = sel;
    gate.left = null;
    closeSheet();
    updateGateUI();
    var input = document.getElementById('pw');
    if (input) { try { input.focus(); } catch (e) {} }
  }
  function renderGate() {
    stopGateTimer();
    var app = document.getElementById('app');
    app.innerHTML = '<main class="gate">' +
      '<img src="icons/icon-192.png" alt="" width="64" height="64" class="gate-icon">' +
      '<h1 class="gate-title">셀 출석·기도제목</h1>' +
      '<p class="gate-sub">소속 셀을 고르고 4자리 숫자 비밀번호를 입력해 주세요.</p>' +
      '<form id="gateForm" class="gate-form" novalidate autocomplete="off">' +
        '<p id="cellFieldLabel" class="gate-label">소속 셀</p>' +
        '<button type="button" id="cellField" class="cell-field" data-act="gate-open-picker" aria-haspopup="dialog" aria-labelledby="cellFieldLabel cellFieldText">' +
          '<span id="cellFieldText" class="cell-field-text is-placeholder">셀 선택</span>' + ic('chevron-down') +
        '</button>' +
        '<label for="pw" id="pwLabel" class="gate-label gate-label-pw">셀 공통 입장 비밀번호</label>' +
        '<div class="pw-wrap">' +
          '<input id="pw" name="password" type="password" inputmode="numeric" pattern="[0-9]*" enterkeyhint="go" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" maxlength="4" placeholder="4자리 숫자 비밀번호" class="input pw-input" aria-describedby="pw-msg" aria-invalid="false">' +
          '<button type="button" id="pwEye" class="btn btn-ghost icon-btn pw-eye" aria-label="비밀번호 보기">' + ic('eye') + '</button>' +
        '</div>' +
        '<div id="pw-msg" class="gate-msg" role="alert" aria-live="polite"></div>' +
        '<button type="submit" id="pwSubmit" class="btn btn-primary gate-submit btn-block" disabled>들어가기</button>' +
      '</form>' +
    '</main>';
    gate = { busy: false, visible: false, left: null, selected: null };
    var input = document.getElementById('pw');
    var eye = document.getElementById('pwEye');
    input.addEventListener('input', updateGateUI);
    eye.addEventListener('click', function () {
      gate.visible = !gate.visible;
      input.type = gate.visible ? 'text' : 'password';
      eye.setAttribute('aria-label', gate.visible ? '비밀번호 숨기기' : '비밀번호 보기');
      eye.innerHTML = ic(gate.visible ? 'eye-off' : 'eye');
      input.focus();
    });
    updateGateUI();
  }
  async function onGateSubmit(e) {
    e.preventDefault();
    if (!gate || gate.busy) return;
    var input = document.getElementById('pw');
    var lk = lockSnapshot();
    if (lk.until > Date.now()) { updateGateUI(); return; }
    if (!gate.selected) { updateGateUI(); return; }
    var pw = input.value;
    if (!isFourDigits(pw)) { updateGateUI(); return; }
    gate.busy = true;
    gate.left = null;
    updateGateUI();
    var res = null;
    try { res = await attemptSelected(pw, gate.selected); } catch (err) { res = null; }
    if (!gate) return;
    if (res) {
      lsDel(K.lock);
      stopGateTimer();
      gate = null;
      var session = { r: res.kind, c: res.kind === 'cell' ? res.id : null, k: bufToB64(res.bits), exp: Date.now() + SESSION_MS };
      lsSet(K.session, session);
      await openSession(res.plain, session);
      window.scrollTo(0, 0);
      return;
    }
    gate.busy = false;
    input.value = '';
    var cur = lockSnapshot();
    cur.n = (cur.n || 0) + 1;
    var waitMs = backoffMs(cur.n);
    if (cur.n >= MAX_FAIL) {
      cur.n = 0; cur.until = Date.now() + LOCK_MS;
      lsSet(K.lock, cur);
      gate.left = null;
    } else if (waitMs > 0) {
      // 3회 5초 · 4회 15초: 짧은 지수 백오프 뒤 다시 시도할 수 있다.
      cur.until = Date.now() + waitMs;
      lsSet(K.lock, cur);
      gate.left = null;
    } else {
      lsSet(K.lock, cur);
      gate.left = MAX_FAIL - cur.n;
    }
    updateGateUI();
    try { input.focus(); } catch (err2) {}
  }

  /* ======================================================================
   *  RENDER — APP SHELL
   * ====================================================================== */
  function render() {
    if (!S.session) { renderGate(); return; }
    S.tab = resolveTab(S.tab);
    var app = document.getElementById('app');
    app.innerHTML = shellHTML();
    var main = document.getElementById('main');
    if (S.tab === 'combined') main.innerHTML = combinedTabHTML();
    else if (S.tab === 'prayer') main.innerHTML = prayerTabHTML();
    else if (S.tab === 'status') main.innerHTML = statusTabHTML();
    else if (S.tab === 'manage') main.innerHTML = manageTabHTML();
    else main.innerHTML = attendanceTabHTML();
  }

  function shellHTML() {
    var cell = S.cell;
    var html = '<div class="container">';
    if (S.tab !== 'prayer') {
      html += '<header class="app-header"><div class="min-w-0">' +
        '<p class="muted-sm">' + esc(groupHeaderLabel(cell)) + '</p>' +
        '<h1 class="h1">' + esc(cell.leader_name) + ' 셀</h1></div>' +
        (S.isAdmin
          ? '<button type="button" class="btn btn-secondary" data-act="cell-picker">셀 바꾸기</button>'
          : '<button type="button" class="btn btn-outline cell-switch-btn" data-act="switch-cell">' + ic('arrow-left-right') + '셀 변경</button>') +
        '</header>';
    }
    if (S.tab === 'attendance' || S.tab === 'combined') html += dateNavHTML();
    html += '<main id="main"></main></div>';
    html += tabbarHTML();
    return html;
  }

  function dateNavHTML() {
    var ts = attendanceSunday();
    return '<nav aria-label="날짜 이동" class="datenav">' +
      '<button type="button" class="btn btn-outline icon-btn" aria-label="이전 주" data-act="prev-week">' + ic('chevron-left') + '</button>' +
      '<p aria-live="polite" class="datenav-center"><span class="datenav-date">' + formatSunday(S.date) + '</span>' +
      '<span class="datenav-rel">' + relativeWeek(S.date, ts) + '</span></p>' +
      '<button type="button" class="btn btn-outline icon-btn" aria-label="다음 주" data-act="next-week">' + ic('chevron-right') + '</button>' +
      '<button type="button" class="btn btn-secondary datenav-today" data-act="this-week"' + (S.date === ts ? ' disabled' : '') + '>이번 주</button>' +
      '</nav>';
  }

  function prayerWeekNavHTML() {
    var ts = upcomingSunday();
    return '<nav aria-label="기도 주일 이동" class="datenav">' +
      '<button type="button" class="btn btn-outline icon-btn" aria-label="이전 주" data-act="prayer-prev-week">' + ic('chevron-left') + '</button>' +
      '<p aria-live="polite" class="datenav-center"><span class="datenav-date">' + formatSunday(S.prayerDate) + '</span>' +
      '<span class="datenav-rel">' + relativeWeek(S.prayerDate, ts) + '</span></p>' +
      '<button type="button" class="btn btn-outline icon-btn" aria-label="다음 주" data-act="prayer-next-week">' + ic('chevron-right') + '</button>' +
      '<button type="button" class="btn btn-secondary datenav-today" data-act="prayer-this-week"' + (S.prayerDate === ts ? ' disabled' : '') + '>이번 주</button>' +
      '</nav>';
  }

  function tabbarHTML() {
    var tabs = tabsForUi();
    var out = '<nav aria-label="메뉴" class="tabbar"><div class="tabbar-inner' + (tabs.length === 3 ? ' is-3' : '') + '">';
    tabs.forEach(function (t) {
      var active = S.tab === t.v;
      out += '<button type="button" class="tabbtn' + (active ? ' is-active' : '') + (active && t.v === 'prayer' ? ' is-prayer' : '') + '"' +
        (active ? ' aria-current="page"' : '') + ' data-tab="' + t.v + '">' + ic(t.icon) + '<span>' + t.label + '</span></button>';
    });
    return out + '</div></nav>';
  }

  function memberNameHTML(m) {
    var dn = displayName(m);
    var out = '<span class="mname"><span class="nm">' + esc(dn) + '</span>';
    if (m.birth_year && !hidesBirthYear() && !isUnknownName(m.name)) out += '<span class="yr">' + esc(m.birth_year) + '</span>';
    if (m.needs_check) out += '<span class="badge-check">확인필요</span>';
    return out + '</span>';
  }

  /* ---------------- 출석 탭 ---------------- */
  function attendanceTabHTML() {
    var attMap = S.att[S.date] || {};
    var roster = membersForAttendance(S.members, attMap);
    var t = tallyAttendance(S.members, attMap);
    var weekPrayers = (S.prayers || []).filter(function (p) { return prayerWeekOf(p) === S.date; });
    var pr = tallyPrayers(weekPrayers);
    var counts = [['출석', t.present], ['온라인', t.online], ['결석', t.absent], ['미정', t.undecided]];

    var html = '<div class="stack">';
    html += '<section aria-label="요약" class="summary">' +
      '<p class="summary-date">' + formatSunday(S.date) + '</p>' +
      '<div class="summary-row">' +
        '<p class="summary-lead">출석 <span class="summary-big">' + t.present + '</span><span class="summary-total"> / ' + t.total + '명</span></p>' +
        '<p class="summary-rate">' + t.rate + '%</p>' +
      '</div>' +
      '<div role="progressbar" aria-label="출석률" aria-valuenow="' + t.rate + '" aria-valuemin="0" aria-valuemax="100" class="progress"><div class="progress-bar" style="width:' + t.rate + '%"></div></div>' +
      '<dl class="summary-counts">' + counts.map(function (c) {
        return '<div class="summary-count"><dt>' + c[0] + '</dt><dd>' + c[1] + '</dd></div>';
      }).join('') + '</dl>' +
      '<p class="summary-foot">기도제목 진행 <b>' + pr.ongoing + '</b> · 응답 <b>' + pr.answered + '</b></p>' +
      '</section>';

    html += '<div class="grid2">' +
      '<button type="button" class="btn btn-outline" data-act="mark-all"' + (roster.length === 0 ? ' disabled' : '') + '>' + ic('check-check') + '전체 출석</button>' +
      '<button type="button" class="btn btn-outline" data-act="reset"' + (roster.length === 0 ? ' disabled' : '') + '>' + ic('rotate-ccw') + '초기화</button>' +
      '</div>';

    if (cardUiEnabled()) {
      // 카드형 출석 화면: 지난 주일 가져오기 보조 버튼 + 셀원 카드
      html += '<div class="grid2">' +
        '<button type="button" class="btn btn-outline btn-quick" data-act="carry-attendance">지난 내용 가져오기</button>' +
        '<button type="button" class="btn btn-outline btn-quick" data-act="carry-prayer">지난 기도 가져오기</button>' +
        '</div>';
      if (roster.length === 0) {
        html += '<p class="empty">출석할 셀원이 없어요.</p>';
      } else {
        html += '<ul class="mc-list">' + roster.map(function (m) { return memberCardHTML(m, attMap); }).join('') + '</ul>';
      }
    } else {
      html += '<ul class="card-list pad">' + roster.map(function (m) {
        var e = attMap[m.id] || { s: null, r: '' };
        var st = e.s || null;
        var dn = displayName(m);
        var lead = avatarsEnabled(m.cell_id)
          ? avatarHTML(m, 'att-ava' + (st ? ' is-' + st : ''))
          : '<span aria-hidden="true" class="att-dot' + (st ? ' is-' + st : '') + '"></span>';
        return '<li class="att-row" data-member="' + esc(m.id) + '">' +
          '<div class="att-line">' +
            lead +
            memberNameHTML(m) +
            '<div role="group" aria-label="' + esc(dn) + ' 출석" class="att-btns">' +
              STATUSES.map(function (x) {
                return '<button type="button" class="status-btn' + (st === x.v ? ' is-' + x.v : '') + '" aria-label="' + esc(dn) + ' ' + x.label + '" aria-pressed="' + (st === x.v) + '" data-act="status" data-id="' + esc(m.id) + '" data-status="' + x.v + '">' + x.label + '</button>';
              }).join('') +
            '</div>' +
          '</div>' +
          (st === 'absent' ? '<input class="input reason-input" aria-label="' + esc(dn) + ' 결석 사유" placeholder="결석 사유 (선택)" maxlength="200" value="' + esc(e.r || '') + '" data-reason="' + esc(m.id) + '" enterkeyhint="done">' : '') +
          '</li>';
      }).join('') + '</ul>';
    }

    html += '<button type="button" class="btn btn-primary btn-lg btn-block" data-act="copy-report">' + ic('copy') + '출석 복사</button>';
    html += '</div>';
    return html;
  }

  /* ---------------- 통합 탭(출석·기도, 카드형 셀) ---------------- */
  function combinedTabHTML() {
    var attMap = S.att[S.date] || {};
    var roster = membersForAttendance(S.members, attMap);
    var t = tallyAttendance(S.members, attMap);
    // 기도 목록·복사도 출석 탭과 같은 주일을 본다.
    if (prayerWeeksEnabled()) S.prayerDate = S.date;
    var weekPrayers = (S.prayers || []).filter(function (p) { return prayerWeekOf(p) === S.date; });
    var pr = tallyPrayers(weekPrayers);
    var answeredOpen = prayerRows([S.cellId], null, 'answered');
    var answeredLocked = lockedPrayerCount([S.cellId], null, 'answered');
    var answeredTotal = answeredOpen.length + answeredLocked;
    var counts = [['출석', t.present], ['온라인', t.online], ['결석', t.absent], ['미정', t.undecided]];

    var html = '<div class="stack">';
    html += '<section aria-label="요약" class="summary">' +
      '<p class="summary-date">' + formatSunday(S.date) + '</p>' +
      '<div class="summary-row">' +
        '<p class="summary-lead">출석 <span class="summary-big">' + t.present + '</span><span class="summary-total"> / ' + t.total + '명</span></p>' +
        '<p class="summary-rate">' + t.rate + '%</p>' +
      '</div>' +
      '<div role="progressbar" aria-label="출석률" aria-valuenow="' + t.rate + '" aria-valuemin="0" aria-valuemax="100" class="progress"><div class="progress-bar" style="width:' + t.rate + '%"></div></div>' +
      '<dl class="summary-counts">' + counts.map(function (c) {
        return '<div class="summary-count"><dt>' + c[0] + '</dt><dd>' + c[1] + '</dd></div>';
      }).join('') + '</dl>' +
      '<p class="summary-foot">기도제목 진행 <b>' + pr.ongoing + '</b> · 응답 <b>' + pr.answered + '</b></p>' +
      '</section>';

    // v12: 셀리더 전체 열기/모두 잠그기 버튼(개별 잠금 셀 전용)
    if (prayerLockEnabled()) {
      html += S.leaderUnlocked
        ? '<button type="button" class="btn btn-outline btn-block leader-btn is-on" data-act="leader-lock">🔒 모두 잠그기</button>'
        : '<button type="button" class="btn btn-primary btn-block leader-btn" data-act="leader-unlock">🔓 셀리더 전체 열기</button>';
    }

    html += '<div class="grid2">' +
      '<button type="button" class="btn btn-outline" data-act="mark-all"' + (roster.length === 0 ? ' disabled' : '') + '>' + ic('check-check') + '전체 출석</button>' +
      '<button type="button" class="btn btn-outline" data-act="reset"' + (roster.length === 0 ? ' disabled' : '') + '>' + ic('rotate-ccw') + '초기화</button>' +
      '</div>';
    html += '<div class="grid2">' +
      '<button type="button" class="btn btn-outline btn-quick" data-act="carry-attendance">지난 내용 가져오기</button>' +
      '<button type="button" class="btn btn-outline btn-quick" data-act="carry-prayer">지난 기도 가져오기</button>' +
      '</div>';

    if (roster.length === 0) {
      html += '<p class="empty">출석할 셀원이 없어요.</p>';
    } else {
      html += '<ul class="mc-list">' + roster.map(function (m) { return memberCardHTML(m, attMap); }).join('') + '</ul>';
    }

    // 카드형 통합 화면: 카드의 기도제목 입력칸과 겹치는 '진행 중' 영역·필터 칩·추가 버튼은 두지 않고,
    // 겹치지 않는 '응답된 기도' 아코디언만 카드 아래에 둔다.
    html += '<section aria-label="응답된 기도">' +
      '<button type="button" class="answered-toggle" aria-expanded="' + (S.showAnswered ? 'true' : 'false') + '" data-act="toggle-answered">응답된 기도 (' + answeredTotal + ')' + ic('chevron-down') + '</button>' +
      (S.showAnswered
        ? '<div class="mt-2">' + (answeredTotal === 0
            ? '<p class="empty-plain">아직 응답된 기도가 없어요.</p>'
            : '<ul class="prayer-list">' + answeredOpen.map(prayerItemHTML).join('') +
              (answeredLocked > 0 ? '<li class="prayer-locked-row">🔒 잠긴 기도제목 (' + answeredLocked + '건)</li>' : '') +
              '</ul>') + '</div>'
        : '') +
      '</section>';

    html += '<div class="grid2">' +
      '<button type="button" class="btn btn-primary btn-lg" data-act="copy-report">' + ic('copy') + '출석 복사</button>' +
      (prayerCopyLocked()
        ? '<button type="button" class="btn btn-primary btn-lg is-leader-only" data-act="copy-prayer-topics" aria-label="기도제목 복사 (셀리더 전용)">🔒 기도제목 복사</button>'
        : '<button type="button" class="btn btn-primary btn-lg" data-act="copy-prayer-topics">' + ic('copy') + '기도제목 복사</button>') +
      '</div>';
    html += '</div>';
    return html;
  }

  /* ---------------- 카드형 출석 ---------------- */
  // 이 주일의 그 셀원 '진행 중' 기도제목을 최신순으로.
  function ongoingPrayersOf(memberId, week) {
    var list = S.prayersCache[S.cellId] || [];
    return list.filter(function (p) {
      return p.member_id === memberId && p.status === 'ongoing' && prayerWeekOf(p) === week;
    }).sort(function (a, b) { return a.created_at < b.created_at ? 1 : (a.created_at > b.created_at ? -1 : 0); });
  }
  function memberCardHTML(m, attMap) {
    var e = attMap[m.id] || { s: null, r: '' };
    var st = e.s || null;
    var dn = displayName(m);
    var phone = m.phone ? String(m.phone).trim() : '';
    var mine = ongoingPrayersOf(m.id, S.date);
    var rec = mine.length ? mine[0] : null;
    var html = '<li class="member-card' + (st ? ' is-' + st : '') + '" data-member="' + esc(m.id) + '">';
    html += '<div class="mc-top">' +
      avatarHTML(m, 'mc-ava' + (st ? ' is-' + st : '')) +
      '<div class="mc-id">' +
        '<p class="mc-name">' + esc(dn) + '</p>' +
        (m.is_leader ? '<p class="mc-role">셀리더</p>' : '') +
        (phone ? '<a class="mc-phone" href="tel:' + esc(telHref(phone)) + '" aria-label="' + esc(dn) + '에게 전화">' + esc(phone) + '</a>' : '') +
      '</div>' +
    '</div>';
    html += '<div role="group" aria-label="' + esc(dn) + ' 출석" class="mc-btns">' + STATUSES.map(function (x) {
      return '<button type="button" class="mc-btn' + (st === x.v ? ' is-' + x.v : '') + '" aria-label="' + esc(dn) + ' ' + x.label + '" aria-pressed="' + (st === x.v) + '" data-act="status" data-id="' + esc(m.id) + '" data-status="' + x.v + '">' + x.label + '</button>';
    }).join('') + '</div>';
    var locked = prayerLockEnabled() && !S.memberKeys[m.id];
    if (locked) {
      html += '<div class="mc-lock" aria-label="' + esc(dn) + ' 기도제목 잠김">' +
        '<p class="mc-lock-title">🔒 기도제목이 잠겨 있어요</p>' +
        '<button type="button" class="btn btn-outline mc-unlock-btn" data-act="unlock-member" data-id="' + esc(m.id) + '">' + ic('lock') + '비밀번호 입력</button>' +
      '</div>';
    } else {
      html += '<label class="mc-label"><span class="mc-cap">기도제목</span>' +
        '<textarea class="mc-input" rows="2" maxlength="500" placeholder="기도제목을 입력해 주세요" data-card-prayer="' + esc(m.id) + '">' + esc(rec ? rec.content || '' : '') + '</textarea></label>';
      var hasPrayer = !!(rec && rec.content && rec.content.trim());
      html += '<div class="mc-foot">' +
        '<label class="mc-check"><input type="checkbox" data-urgent="' + esc(m.id) + '"' + (rec && rec.urgent ? ' checked' : '') + '><span>긴급 기도</span></label>' +
        '<button type="button" class="mc-answer" data-act="card-answer" data-id="' + esc(m.id) + '"' + (hasPrayer ? '' : ' hidden') + '>' + ic('check') + '응답 완료</button>' +
        (prayerLockEnabled() && S.unlockSrc[m.id] === 'pin'
          ? '<button type="button" class="mc-lockbtn mc-pinbtn" data-act="change-pin" data-id="' + esc(m.id) + '" aria-label="' + esc(dn) + ' 기도제목 비밀번호 변경">비번 변경</button>' +
            '<button type="button" class="mc-lockbtn" data-act="lock-member" data-id="' + esc(m.id) + '" aria-label="' + esc(dn) + ' 기도제목 다시 잠그기">' + ic('lock') + '잠그기</button>'
          : '') +
      '</div>';
    }
    html += '</li>';
    return html;
  }

  // 카드의 기도제목 입력값을 기도 탭과 같은 기도제목 레코드에 저장한다(암호화 후 localStorage).
  function commitCardPrayer(memberId, text) {
    var list = S.prayersCache[S.cellId];
    if (!list) return Promise.resolve();
    var week = S.date;
    var trimmed = String(text == null ? '' : text).trim();
    var mine = ongoingPrayersOf(memberId, week);
    if (!trimmed) {
      if (mine.length) {
        var kept = list.filter(function (p) {
          return !(p.member_id === memberId && p.status === 'ongoing' && prayerWeekOf(p) === week);
        });
        S.prayersCache[S.cellId] = kept;
        S.prayers = kept;
        saveCellPrayers(S.cellId);
      }
      return Promise.resolve();
    }
    var rec = mine.length ? mine[0] : null;
    if (!rec) {
      rec = {
        id: newPrayerId(), cell_id: S.cellId, member_id: memberId, status: 'ongoing',
        week: week, created_at: new Date().toISOString(), enc: '', content: '', urgent: false
      };
      list.unshift(rec);
    }
    rec.content = text;
    S.prayers = list;
    return encPrayerFor(memberId, text).then(function (enc) {
      rec.enc = enc;
      saveCellPrayers(S.cellId);
    }, function () {
      saveCellPrayers(S.cellId);
    });
  }
  // 카드의 기도제목을 '응답됨'으로 옮긴다. 카드 입력칸은 비워지고 아래 '응답된 기도 (N)'에 나타난다.
  async function answerCardPrayer(memberId) {
    if (!S.prayersCache[S.cellId]) await ensureCellPrayers(S.cellId);
    await flushCardPrayer(memberId);
    var list = S.prayersCache[S.cellId];
    if (!list) return;
    var week = S.date;
    var mine = ongoingPrayersOf(memberId, week).filter(function (p) { return p.content && p.content.trim(); });
    if (!mine.length) { toast('응답할 기도제목이 없어요.'); return; }
    mine[0].status = 'answered';
    S.prayers = list;
    saveCellPrayers(S.cellId);
    S.showAnswered = true;
    render();
    toast('응답된 기도로 옮겼어요.');
  }
  function toggleCardUrgent(memberId, checked) {
    if (prayerLockEnabled() && !S.memberKeys[memberId]) return;
    var list = S.prayersCache[S.cellId];
    if (!list) return;
    var week = S.date;
    var mine = ongoingPrayersOf(memberId, week);
    var rec = mine.length ? mine[0] : null;
    if (!rec) {
      if (!checked) return;
      rec = {
        id: newPrayerId(), cell_id: S.cellId, member_id: memberId, status: 'ongoing',
        week: week, created_at: new Date().toISOString(), enc: '', content: '', urgent: true
      };
      list.unshift(rec);
      encPrayerFor(memberId, '').then(function (enc) {
        rec.enc = enc;
        saveCellPrayers(S.cellId);
      }, function () {
        saveCellPrayers(S.cellId);
      });
    } else {
      rec.urgent = !!checked;
      saveCellPrayers(S.cellId);
    }
    S.prayers = list;
  }
  function flushCardPrayer(id) {
    if (cardPrayerTimers[id]) { clearTimeout(cardPrayerTimers[id]); delete cardPrayerTimers[id]; }
    if (!(id in cardPrayerPending)) return null;
    var val = cardPrayerPending[id];
    delete cardPrayerPending[id];
    return commitCardPrayer(id, val);
  }
  function flushAllCardPrayers() {
    var ids = Object.keys(cardPrayerPending);
    if (!ids.length) return Promise.resolve();
    return Promise.all(ids.map(function (id) { return flushCardPrayer(id); }));
  }
  function carryAttendance() {
    var prev = addWeeks(S.date, -1);
    var prevMap = S.att[prev] || {};
    var curMap = S.att[S.date] || {};
    var roster = membersForAttendance(S.members, curMap);
    var copied = 0;
    var hadPrev = false;
    roster.forEach(function (m) {
      var pe = prevMap[m.id];
      if (!pe || !pe.s) return;
      hadPrev = true;
      var ce = curMap[m.id];
      if (ce && ce.s) return; // 이번 주일에 이미 표시한 셀원은 그대로 둔다.
      // 직전 주일의 출석 상태만 복사한다(기존에 이 날짜에 저장된 결석 사유 r 은 그대로 둠).
      curMap[m.id] = Object.assign({}, ce || {}, { s: pe.s });
      copied += 1;
    });
    if (!copied) {
      toast(hadPrev ? '이번 주일에 이미 다 표시되어 있어요.' : formatSunday(prev) + '에 저장된 출석 기록이 없어요.');
      return;
    }
    S.att[S.date] = curMap;
    saveAttendance();
    render();
    toast('지난 주일 출석을 ' + copied + '명 불러왔어요.');
  }
  async function carryPrayer() {
    await ensureCellPrayers(S.cellId);
    var prev = addWeeks(S.date, -1);
    var list = S.prayersCache[S.cellId] || [];
    var prevOngoing = list.filter(function (p) {
      return prayerWeekOf(p) === prev && p.status === 'ongoing' && p.content && p.content.trim() && isPrayerReadable(p);
    });
    var lockedPrev = lockedPrayerCount([S.cellId], null, 'ongoing', prev);
    var added = 0;
    for (var i = 0; i < prevOngoing.length; i++) {
      var p = prevOngoing[i];
      var has = list.some(function (q) {
        return q.member_id === p.member_id && prayerWeekOf(q) === S.date && q.content && q.content.trim();
      });
      if (has) continue;
      var enc = '';
      try { enc = await encPrayerFor(p.member_id, p.content); } catch (e) {}
      list.unshift({
        id: newPrayerId(), cell_id: S.cellId, member_id: p.member_id, status: 'ongoing',
        week: S.date, created_at: new Date().toISOString(), enc: enc, content: p.content, urgent: false
      });
      added += 1;
    }
    if (!added) {
      if (lockedPrev > 0 && !prevOngoing.length) {
        toast('잠긴 기도제목 ' + lockedPrev + '건은 셀리더 전체 열기를 먼저 해 주세요.');
        return;
      }
      toast(prevOngoing.length ? '이번 주일에 이미 다 불러왔어요.' : formatSunday(prev) + '에 저장된 기도제목이 없어요.');
      return;
    }
    S.prayersCache[S.cellId] = list;
    S.prayers = list;
    saveCellPrayers(S.cellId);
    render();
    toast('지난 주일 기도제목 ' + added + '건을 불러왔어요.' + (lockedPrev > 0 ? ' (잠긴 기도제목 ' + lockedPrev + '건은 제외)' : ''));
  }

  /* ---------------- 기도 탭 ---------------- */
  function prayerRows(cellIds, memberId, status) {
    var list = [];
    var weekFilter = prayerWeeksEnabled() ? S.prayerDate : null;
    var cids = cellIds == null ? S.cells.map(function (c) { return c.id; }) : cellIds;
    cids.forEach(function (id) {
      var arr = S.prayersCache[id] || [];
      arr.forEach(function (p) {
        if (p.status !== status) return;
        if (!isPrayerReadable(p)) return;
        if (!p.content || !p.content.trim()) return;
        if (memberId && p.member_id !== memberId) return;
        if (weekFilter && prayerWeekOf(p) !== weekFilter) return;
        list.push(p);
      });
    });
    list.sort(function (a, b) { return a.created_at < b.created_at ? 1 : (a.created_at > b.created_at ? -1 : 0); });
    return list;
  }
  // 잠겨 있어 내용을 읽을 수 없는 기도제목 개수(제목/본문 노출 없이 개수만 셈).
  function lockedPrayerCount(cellIds, memberId, status, week) {
    if (!prayerLockEnabled()) return 0;
    var cids = cellIds == null ? [S.cellId] : cellIds;
    var weekFilter = prayerWeeksEnabled() ? (week || S.prayerDate) : null;
    var count = 0;
    cids.forEach(function (id) {
      if (id !== S.cellId) return;
      var arr = S.prayersCache[id] || [];
      arr.forEach(function (p) {
        if (p.status !== status) return;
        if (S.memberKeys[p.member_id]) return;
        if (!p.enc) return;
        if (memberId && p.member_id !== memberId) return;
        if (weekFilter && prayerWeekOf(p) !== weekFilter) return;
        count += 1;
      });
    });
    return count;
  }

  function prayerItemHTML(p) {
    var answered = p.status === 'answered';
    var name = prayerName(p);
    var cellLabel = p.cell_id === S.cellId ? null : ((cellOf(p.cell_id) || {}).leader_name || '') + ' 셀';
    var pm = findMember(p.cell_id, p.member_id);
    var metaAva = pm ? avatarHTML(pm, 'ava-meta') : '';
    var urgentBadge = prayerWeeksEnabled() && p.urgent ? '<span class="urgent-badge">긴급</span>' : '';
    var weekBadge = '';
    if (prayerWeeksEnabled()) {
      var wk = prayerWeekOf(p);
      if (wk) weekBadge = '<span class="week-badge">' + esc(formatSunday(wk)) + '</span>';
    }
    return '<li class="prayer-card">' +
      '<button type="button" role="checkbox" aria-checked="' + answered + '" aria-label="' + esc(name) + ' 기도 응답됨" class="checkbtn" data-act="toggle-prayer" data-id="' + esc(p.id) + '">' +
        '<span class="checkcircle' + (answered ? ' is-on' : '') + '">' + (answered ? ic('check') : '') + '</span>' +
      '</button>' +
      '<div class="prayer-body">' +
        '<p class="prayer-text' + (answered ? ' is-answered' : '') + '">' + esc(p.content) + '</p>' +
        '<p class="prayer-meta">' + urgentBadge + weekBadge + metaAva + esc(name) + ' · ' + formatDay(p.created_at) + (cellLabel ? ' · ' + esc(cellLabel) : '') + '</p>' +
      '</div>' +
      '<div class="prayer-actions">' +
        '<button type="button" class="btn btn-ghost icon-btn" aria-label="' + esc(name) + ' 기도제목 수정" data-act="edit-prayer" data-id="' + esc(p.id) + '">' + ic('pencil') + '</button>' +
        '<button type="button" class="btn btn-ghost icon-btn" aria-label="' + esc(name) + ' 기도제목 삭제" data-act="delete-prayer" data-id="' + esc(p.id) + '">' + ic('trash') + '</button>' +
      '</div>' +
      '</li>';
  }

  function prayerTabHTML() {
    var groupCount = {};
    S.cells.forEach(function (c) { groupCount[c.group_name] = 1; });
    var groupCountNum = Object.keys(groupCount).length;
    var memberTotal = S.cells.reduce(function (sum, c) { return sum + c.member_count; }, 0);
    var activeMembers = S.members.filter(function (m) { return !m.is_resting; });
    var cellIds = S.isAdmin ? cellsInScope(S.scope, S.cell, S.cells) : [S.cellId];
    var ongoing = prayerRows(cellIds, S.memberFilter, 'ongoing');
    var answered = prayerRows(cellIds, S.memberFilter, 'answered');

    var html = '<div class="stack">';
    html += '<header>' +
      '<h1 class="h1-lg">' + (S.isAdmin ? '드림공동체 ' + S.cells.length + '셀' : esc(S.cell.leader_name) + ' 셀 기도제목') + '</h1>' +
      '<p class="muted-sm mt-0.5">목동 지구촌교회 드림공동체 · ' +
        (S.isAdmin ? groupCountNum + '개 중그룹 · ' + S.cells.length + '셀 ' + memberTotal + '명' : (S.cell.group_display ? esc(S.cell.group_display) : esc(S.cell.group_name) + ' 중그룹') + ' · ' + S.cell.member_count + '명') +
      '</p>' +
      '<p class="caution">' + ic('lock') + '기도제목은 개인정보이므로 외부 공유 금지</p>' +
      '</header>';

    if (prayerWeeksEnabled()) {
      html += prayerWeekNavHTML();
    }

    if (S.isAdmin) {
      html += '<button type="button" class="pickerbar" data-act="cell-picker" aria-label="기준 셀 선택">' +
        '<span class="lb">기준 셀</span>' +
        '<span class="main"><span class="nm">' + String(S.cell.id).padStart(2, '0') + ' ' + esc(S.cell.leader_year) + ' ' + esc(S.cell.leader_name) + '</span>' +
        '<span class="sub">' + esc(S.cell.group_name) + ' 중그룹 · ' + S.cell.member_count + '명</span></span>' +
        ic('chevron-down') + '</button>';
      html += '<div role="group" aria-label="범위" class="scope-row">' + SCOPES.map(function (s) {
        return '<button type="button" class="pill' + (S.scope === s.v ? ' is-selected' : '') + '" aria-pressed="' + (S.scope === s.v) + '" data-act="scope" data-scope="' + s.v + '">' + s.label + '</button>';
      }).join('') + '</div>';
    }

    html += '<div role="group" aria-label="셀원" class="chips">' +
      '<button type="button" class="pill' + (!S.memberFilter ? ' is-selected' : '') + '" aria-pressed="' + (!S.memberFilter) + '" aria-label="셀원 전체" data-act="member" data-id="">전체</button>' +
      activeMembers.map(function (m) {
        var av = avatarHTML(m, 'ava-chip');
        return '<button type="button" class="pill' + (S.memberFilter === m.id ? ' is-selected' : '') + (av ? ' has-ava' : '') + '" aria-pressed="' + (S.memberFilter === m.id) + '" data-act="member" data-id="' + esc(m.id) + '">' +
          av + '<span>' + (m.birth_year ? esc(m.birth_year) + ' ' : '') + esc(displayName({ name: m.name, birth_year: null })) + '</span></button>';
      }).join('') +
      '</div>';

    html += '<button type="button" class="btn btn-ink btn-block h14" data-act="add-prayer"' + (activeMembers.length === 0 ? ' disabled' : '') + '>' + ic('plus') + '기도제목 추가</button>';

    html += '<section aria-label="진행 중인 기도">' +
      '<div class="section-head"><h2>진행 중 ' + ongoing.length + '</h2>' +
        (ongoing.length > 0 && !prayerWeeksEnabled() ? '<button type="button" class="btn btn-ghost" data-act="copy-list">' + ic('copy') + '전체 복사</button>' : '') +
      '</div>' +
      (ongoing.length === 0
        ? '<p class="empty">' + (prayerWeeksEnabled() ? formatSunday(S.prayerDate) + '에는 진행 중인 기도제목이 없어요.<br>‹ ›로 다른 주일을 볼 수 있어요.' : '진행 중인 기도제목이 없어요.') + '</p>'
        : '<ul class="prayer-list">' + ongoing.map(prayerItemHTML).join('') + '</ul>') +
      '</section>';

    html += '<section aria-label="응답된 기도">' +
      '<button type="button" class="answered-toggle" aria-expanded="' + (S.showAnswered ? 'true' : 'false') + '" data-act="toggle-answered">응답된 기도 (' + answered.length + ')' + ic('chevron-down') + '</button>' +
      (S.showAnswered
        ? '<div class="mt-2">' + (answered.length === 0
            ? '<p class="empty-plain">아직 응답된 기도가 없어요.</p>'
            : '<ul class="prayer-list">' + answered.map(prayerItemHTML).join('') + '</ul>') + '</div>'
        : '') +
      '</section>';

    if (prayerWeeksEnabled()) {
      html += '<button type="button" class="btn btn-primary btn-lg btn-block" data-act="copy-prayer-topics">' + ic('copy') + '기도제목 복사</button>';
    }

    html += '</div>';
    return html;
  }

  /* ---------------- 현황 탭 ---------------- */
  function collectDates() {
    var map = {};
    Object.keys(S.att).forEach(function (d) { if (S.att[d] && Object.keys(S.att[d]).length) map[d] = 1; });
    (S.prayers || []).forEach(function (p) { var wk = prayerWeekOf(p); if (wk) map[wk] = 1; });
    return Object.keys(map).sort().reverse();
  }
  function statsByMember() {
    var stats = {};
    S.members.forEach(function (m) { stats[m.id] = { present: 0, online: 0, absent: 0 }; });
    Object.keys(S.att).forEach(function (d) {
      var m2 = S.att[d] || {};
      Object.keys(m2).forEach(function (mid) {
        var e = m2[mid];
        if (e && e.s && stats[mid]) stats[mid][e.s] += 1;
      });
    });
    return stats;
  }

  function statusTabHTML() {
    var stats = statsByMember();
    var html = '<div class="stack-lg">';

    html += '<section aria-labelledby="rates-title">' +
      '<h2 id="rates-title" class="section-title">셀원별 출석률</h2>' +
      '<ul class="card-list pad">' + S.members.map(function (m) {
        var s = stats[m.id] || { present: 0, online: 0, absent: 0 };
        var weeks = s.present + s.online + s.absent;
        var rate = percent(s.present, weeks);
        return '<li class="rate-row">' +
          '<div class="flex-between"><div class="who">' + avatarHTML(m, 'ava-row') + '<span class="min-w-0">' + memberNameHTML(m) + '</span></div>' +
            '<div class="text-right"><p class="bold tabular">' + (weeks ? rate + '%' : '기록 없음') + '</p>' +
            (weeks > 0 ? '<p class="tiny muted tabular">출석 ' + s.present + ' · 온라인 ' + s.online + ' · 결석 ' + s.absent + '</p>' : '') +
            '</div>' +
          '</div>' +
          (weeks > 0 ? '<div aria-hidden="true" class="minibar"><div class="minibar-fill" style="width:' + rate + '%"></div></div>' : '') +
          '</li>';
      }).join('') + '</ul></section>';

    html += '<section aria-labelledby="history-title">' +
      '<h2 id="history-title" class="section-title">날짜별 기록</h2>';
    var dates = collectDates();
    if (dates.length === 0) {
      html += '<p class="card muted">아직 기록이 없어요. 출석을 체크하면 여기에 날짜별로 모입니다.</p>';
    } else {
      html += '<ul class="card-list">' + dates.map(function (d) {
        var attMap = S.att[d] || {};
        var t = tallyAttendance(S.members, attMap);
        var weekPrayers = (S.prayers || []).filter(function (p) { return prayerWeekOf(p) === d && p.cell_id === S.cellId; });
        var pr = tallyPrayers(weekPrayers);
        var open = S.openDate === d;
        var body = '';
        if (open) {
          // v18: 잠긴 셀(셀리더 전체 열기 전)은 [출석] + 잠금 안내 한 줄만. 기도제목 본문은 절대 넣지 않는다.
          var report = dateReportText(d, true);
          body = '<div class="history-body">' +
            '<pre class="report">' + esc(report) + '</pre>' +
            '<div class="history-actions">' +
              '<button type="button" class="btn btn-secondary" data-act="copy-date" data-date="' + d + '">' + ic('copy') + '복사</button>' +
              '<button type="button" class="btn btn-secondary" data-act="edit-date" data-date="' + d + '">' + ic('pencil') + '수정</button>' +
              '<button type="button" class="btn btn-secondary text-destructive" data-act="delete-date" data-date="' + d + '">' + ic('trash') + '삭제</button>' +
            '</div></div>';
        }
        return '<li>' +
          '<button type="button" class="history-btn" aria-expanded="' + (open ? 'true' : 'false') + '" data-act="toggle-date" data-date="' + d + '">' +
            '<span class="min-w-0"><span class="history-date">' + formatSunday(d) + '</span>' +
            '<span class="history-sub">출석 ' + t.present + ' · 온라인 ' + t.online + ' · 결석 ' + t.absent + ' · 기도 ' + (pr.ongoing + pr.answered) + '</span></span>' +
            ic('chevron-down') +
          '</button>' + body + '</li>';
      }).join('') + '</ul>';
    }
    html += '</section></div>';
    return html;
  }

  /* ---------------- 관리 탭 ---------------- */
  function inlineEditHTML(m) {
    var yearField = hidesBirthYear() ? '' :
      '<label class="field">출생연도<input class="input" name="year" inputmode="numeric" maxlength="4" autocomplete="off" value="' + esc(m.birth_year || '') + '" placeholder="예: 94"></label>';
    var phoneField = cardUiEnabled() ?
      '<label class="field">전화번호<input class="input" name="phone" inputmode="tel" maxlength="20" autocomplete="off" value="' + esc(m.phone || '') + '" placeholder="숫자만 입력해도 돼요"></label>' : '';
    return '<form class="inline-form" data-member-form="' + esc(m.id) + '">' +
      '<label class="field">이름<input class="input" name="name" maxlength="20" autocomplete="off" value="' + esc(m.name === '?' ? '' : m.name) + '" placeholder="이름"></label>' +
      yearField + phoneField +
      '<label class="checkrow"><input type="checkbox" name="resting"' + (m.is_resting ? ' checked' : '') + '> 휴식 중(출석 명단에서 숨김)</label>' +
      '<p class="error-text" hidden></p>' +
      '<div class="grid2"><button type="button" class="btn btn-secondary" data-act="cancel-member">취소</button><button type="submit" class="btn btn-primary">저장</button></div>' +
      '</form>';
  }

  function manageTabHTML() {
    var html = '<div class="stack-lg">';

    html += '<section aria-labelledby="roster-title">' +
      '<h2 id="roster-title" class="section-title">명단 <span class="muted">' + S.members.length + '명</span></h2>' +
      '<ul class="card-list pad">' + S.members.map(function (m) {
        var dn = displayName(m);
        var phone = m.phone ? String(m.phone).trim() : '';
        return '<li class="roster-row">' +
          '<div class="flex-between"><div class="who">' + avatarHTML(m, 'ava-row') +
            '<div class="min-w-0">' + memberNameHTML(m) +
              (phone ? '<a class="row-phone" href="tel:' + esc(telHref(phone)) + '" aria-label="' + esc(dn) + '에게 전화">' + esc(phone) + '</a>' : '') +
            '</div></div>' +
            '<button type="button" class="btn btn-ghost icon-btn" aria-label="' + esc(dn) + ' 명단 수정" data-act="edit-member" data-id="' + esc(m.id) + '">' + ic('pencil') + '</button>' +
          '</div>' +
          (S.editingMember === m.id ? inlineEditHTML(m) : '') +
          '</li>';
      }).join('') + '</ul>' +
      '<p class="tiny muted mt-2" style="padding:0 4px">이름이 「확인필요」로 표시된 칸은 사진 판독이 불확실한 칸이에요. 연필 버튼으로 바로 보완할 수 있어요.</p>' +
      '</section>';

    // v21: 개인 기도제목 잠금 4자리 비밀번호 변경 (일반 셀 입장에서만 — 관리자는 개별 잠금을 쓰지 않는다)
    if (prayerLockEnabled()) {
      html += '<section aria-labelledby="pinchange-title">' +
        '<h2 id="pinchange-title" class="section-title">내 기도제목 비밀번호 변경</h2>' +
        '<div class="card info-card pinchange-card">' +
          '<p>기도제목 잠금에 쓰는 본인 <b>4자리 숫자 비밀번호</b>를 바꿀 수 있어요.</p>' +
          '<p class="muted">서버가 없는 오프라인 앱이라 바꾼 번호는 이 기기에서만 적용돼요. 마음에 안 들면 처음 받은 번호로 되돌릴 수 있고, 셀리더 비밀번호는 그대로예요.</p>' +
          '<button type="button" class="btn btn-primary btn-block" data-act="change-pin">' + ic('lock') + '기도제목 비밀번호 변경</button>' +
        '</div>' +
        '</section>';
    }

    html += '<section aria-labelledby="offline-title">' +
      '<h2 id="offline-title" class="section-title">완전 오프라인 독립형 앱 (아이폰/PWA)</h2>' +
      '<div class="card info-card">' +
        '<p><b>첫 1회 접속·홈 화면 추가 이후 완전 오프라인</b></p>' +
        '<p class="muted">처음 한 번만 열어 홈 화면에 추가해 두면, 그다음부터는 인터넷·서버·Lovable 크레딧 없이 이 기기 안에서만 동작해요(서버·크레딧 비용 0원). 입력한 출석·기도제목은 외부 서버로 전송되지 않고 이 기기 저장소에만 보관돼요.</p>' +
        '<ul class="info-list">' +
          '<li>기도제목 본문은 기기 저장 시 AES-256-GCM으로 암호화</li>' +
          '<li>비밀번호는 솔트 PBKDF2-SHA256 파생 키로만 확인 (파일에 평문 저장 없음)</li>' +
          '<li>첫 설치(프리캐시) 후에는 오프라인에서도 출석·기도 저장·복호화 동작</li>' +
        '</ul>' +
        '<div class="grid2">' +
          '<button type="button" class="btn btn-outline" data-act="backup">' + ic('copy') + 'JSON 백업</button>' +
          '<button type="button" class="btn btn-outline" data-act="restore">JSON 복원</button>' +
        '</div>' +
      '</div>' +
      '</section>';

    var standalone = false;
    try {
      standalone = (window.navigator && window.navigator.standalone === true) ||
        (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches);
    } catch (e) {}
    html += '<section aria-labelledby="install-title">' +
      '<h2 id="install-title" class="section-title">홈 화면에 설치하기 <span class="muted">iOS Safari 3단계</span></h2>' +
      '<div class="card info-card install-card">' +
        '<ol class="install-steps">' +
          '<li><span class="install-num" aria-hidden="true">1</span><span class="install-text">Safari 하단 <b>공유 버튼</b>' + ic('share', 'install-ic') + '을 누르세요</span></li>' +
          '<li><span class="install-num" aria-hidden="true">2</span><span class="install-text"><b>홈 화면에 추가</b>를 선택하세요</span></li>' +
          '<li><span class="install-num" aria-hidden="true">3</span><span class="install-text">오른쪽 위 <b>추가</b>를 누르세요</span></li>' +
        '</ol>' +
        '<p class="tiny muted">' + (standalone ? '지금 홈 화면에 추가된 앱으로 실행 중이에요.' : '홈 화면 아이콘으로 열면 주소창 없이 앱처럼 열리고, 인터넷이 없어도 그대로 쓸 수 있어요. (안드로이드 크롬은 메뉴 ⋮ → 홈 화면에 추가)') + '</p>' +
      '</div>' +
      '</section>';

    var exp = S.session ? formatDay(new Date(S.session.exp).toISOString()) : '';
    html += '<section aria-labelledby="logout-title">' +
      '<h2 id="logout-title" class="section-title">입장 세션</h2>' +
      '<div class="card info-card">' +
        '<p>지금 <b>' + (S.isAdmin ? '관리자' : esc(S.cell.leader_name) + ' 셀') + '</b>(으)로 입장 중이에요. 세션은 30일 뒤 만료돼요.</p>' +
        '<p class="tiny muted">만료일 ' + exp + '</p>' +
        '<button type="button" class="btn btn-destructive-soft btn-block" data-act="logout">' + ic('logout') + '로그아웃</button>' +
      '</div>' +
      '</section>';

    html += '</div>';
    return html;
  }

  /* ======================================================================
   *  ACTIONS
   * ====================================================================== */
  async function switchTab(v) {
    v = resolveTab(v);
    if (S.tab === v) return;
    await flushAllCardPrayers();
    S.tab = v;
    S.editingMember = null;
    S.openDate = null;
    await loadScopeIfNeeded();
    render();
    window.scrollTo(0, 0);
  }

  async function changeCell(cid) {
    await flushAllCardPrayers();
    closeSheet();
    await openCell(cid);
    await afterChange();
    window.scrollTo(0, 0);
  }

  function openCellPicker() {
    var groups = [];
    S.cells.forEach(function (c) { if (groups.indexOf(c.group_name) === -1) groups.push(c.group_name); });
    var list = '';
    groups.forEach(function (g) {
      list += '<p class="picker-group">' + esc(g) + ' 중그룹</p>';
      S.cells.filter(function (c) { return c.group_name === g; }).forEach(function (c) {
        var sel = c.id === S.cellId;
        list += '<button type="button" class="picker-item' + (sel ? ' is-selected' : '') + '" data-act="pick-cell" data-cell="' + c.id + '">' +
          '<span class="picker-name">' + String(c.id).padStart(2, '0') + ' ' + esc(c.leader_year) + ' ' + esc(c.leader_name) + '</span>' +
          '<span class="picker-sub">' + esc(c.group_name) + ' 중그룹 · ' + c.member_count + '명</span>' +
          (sel ? ic('check') : '') + '</button>';
      });
    });
    openSheet({ title: '셀 선택', tall: true, html: '<div>' + list + '</div>' });
  }

  function openPrayerForm(mode, prayer) {
    var active = S.members.filter(function (m) { return !m.is_resting; });
    var defaultMember = prayer ? prayer.member_id : (S.memberFilter || '');
    var body = '';
    if (mode === 'new' && prayerWeeksEnabled()) {
      body += '<p class="muted-sm" style="margin-bottom:8px;font-weight:700">' + formatSunday(S.prayerDate) + ' 기도제목</p>';
    }
    if (mode === 'new') {
      body += '<label class="field">대상 셀원<select class="input" name="member" id="pf-member">' +
        '<option value="">셀원을 선택해 주세요</option>' +
        active.map(function (m) {
          var label = (m.birth_year ? m.birth_year + ' ' : '') + displayName({ name: m.name, birth_year: null });
          return '<option value="' + esc(m.id) + '"' + (m.id === defaultMember ? ' selected' : '') + '>' + esc(label) + '</option>';
        }).join('') +
        '</select></label>';
    }
    body += '<label class="field">기도제목<textarea class="input" name="content" id="pf-content" rows="5" maxlength="500" placeholder="기도제목을 입력해 주세요.">' + (prayer ? esc(prayer.content) : '') + '</textarea></label>' +
      '<p class="error-text" id="pf-error" hidden></p>' +
      '<div class="sheet-actions">' +
        '<button type="button" class="btn btn-secondary" data-act="sheet-close">취소</button>' +
        '<button type="submit" class="btn btn-primary">저장</button>' +
      '</div>';
    openSheet({
      title: mode === 'new' ? '기도제목 추가' : '기도제목 수정',
      html: '<form id="prayerForm" data-mode="' + mode + '"' + (prayer ? ' data-id="' + esc(prayer.id) + '"' : '') + '>' + body + '</form>'
    });
    setTimeout(function () {
      var c = document.getElementById('pf-content');
      if (c) c.focus();
    }, 80);
  }

  async function handlePrayerForm(form) {
    var mode = form.getAttribute('data-mode');
    var contentEl = form.querySelector('#pf-content');
    var errEl = form.querySelector('#pf-error');
    var btn = form.querySelector('button[type="submit"]');
    var content = contentEl.value.trim();
    if (!content) { errEl.hidden = false; errEl.textContent = '기도제목을 입력해 주세요.'; return; }
    if (btn) btn.disabled = true;
    if (mode === 'new') {
      var sel = form.querySelector('#pf-member');
      var memberId = sel ? sel.value : '';
      if (!memberId) { errEl.hidden = false; errEl.textContent = '대상 셀원을 선택해 주세요.'; if (btn) btn.disabled = false; return; }
      var enc = await encPrayer(S.cellId, content);
      var rec = {
        id: 'p' + Date.now() + Math.random().toString(36).slice(2, 8),
        cell_id: S.cellId, member_id: memberId, status: 'ongoing',
        week: prayerWeeksEnabled() ? S.prayerDate : recentSunday(), created_at: new Date().toISOString(), enc: enc, content: content
      };
      await ensureCellPrayers(S.cellId);
      S.prayersCache[S.cellId].unshift(rec);
      saveCellPrayers(S.cellId);
      if (S.memberFilter && S.memberFilter !== memberId) S.memberFilter = null;
      closeSheet();
      toast('기도제목을 추가했어요.');
      await afterChange();
    } else {
      var id = form.getAttribute('data-id');
      var p = findPrayerById(id);
      if (!p) { closeSheet(); return; }
      if (!isPrayerReadable(p)) { closeSheet(); toast('잠긴 기도제목은 셀리더만 수정할 수 있어요.'); return; }
      p.enc = prayerLockEnabled() ? await encPrayerFor(p.member_id, content) : await encPrayer(p.cell_id, content);
      p.content = content;
      saveCellPrayers(p.cell_id);
      closeSheet();
      toast('기도제목을 수정했어요.');
      await afterChange();
    }
  }

  async function togglePrayer(id) {
    var p = findPrayerById(id);
    if (!p) return;
    if (!isPrayerReadable(p)) { toast('잠긴 기도제목은 셀리더만 변경할 수 있어요.'); return; }
    p.status = p.status === 'answered' ? 'ongoing' : 'answered';
    saveCellPrayers(p.cell_id);
    toast(p.status === 'answered' ? '응답된 기도로 옮겼어요.' : '진행 중인 기도로 되돌렸어요.');
    await afterChange();
  }

  function askDeletePrayer(id) {
    var p = findPrayerById(id);
    if (!p) return;
    if (!isPrayerReadable(p)) { toast('잠긴 기도제목은 셀리더만 삭제할 수 있어요.'); return; }
    openConfirm({
      title: '기도제목을 삭제할까요?',
      description: prayerName(p) + ' 님의 기도제목이 지워지고 되돌릴 수 없어요.',
      confirmLabel: '삭제',
      destructive: true,
      onConfirm: async function () {
        var list = S.prayersCache[p.cell_id] || [];
        var idx = -1;
        for (var i = 0; i < list.length; i++) if (list[i].id === p.id) { idx = i; break; }
        if (idx >= 0) list.splice(idx, 1);
        saveCellPrayers(p.cell_id);
        toast('기도제목을 삭제했어요.');
        await afterChange();
      }
    });
  }

  function prayerListTitle() {
    if (S.memberFilter) {
      var m = findMember(S.cellId, S.memberFilter);
      if (m) return displayName(m);
    }
    if (S.isAdmin && S.scope === 'all') return '드림공동체 전체';
    if (S.isAdmin && S.scope === 'group') return S.cell.group_name + ' 중그룹';
    return S.cell.leader_name + ' 셀';
  }

  async function copyPrayerList() {
    // v18: 개별 잠금 셀에서 셀리더 전체 열기 전에는 전체 복사를 실행하지 않는다.
    if (prayerCopyLocked()) {
      toast('전체 기도제목 복사는 셀리더만 가능해요. 상단 ‘셀리더 전체 열기’ 후 이용해 주세요.');
      return;
    }
    var cellIds = S.isAdmin ? cellsInScope(S.scope, S.cell, S.cells) : [S.cellId];
    var rows = prayerRows(cellIds, S.memberFilter, 'ongoing');
    var ok = await copyText(prayerListReport(prayerListTitle(), rows));
    if (ok) toast('기도제목 ' + rows.length + '개를 복사했어요.');
    else toast('복사하지 못했어요. 다시 눌러 주세요.');
  }

  async function copyAttendanceReport() {
    var attMap = S.att[S.date] || {};
    var ok = await copyText(attendanceReport(S.cell, S.date, S.members, attMap));
    if (ok) toast('출석이 복사되었어요.');
    else toast('복사하지 못했어요. 다시 눌러 주세요.');
  }

  function prayerTopicsReport(rows) {
    var m = S.memberFilter ? findMember(S.cellId, S.memberFilter) : null;
    var head = '[기도제목] ' + formatSunday(S.prayerDate) + (m ? ' · ' + displayName(m) : '') + '\n' + groupReportLabel(S.cell) + ' / ' + S.cell.leader_name + ' 셀';
    var lines = rows.map(function (p) {
      var body = p.content ? p.content.trim() : '';
      return prayerName(p) + (p.urgent ? ' [긴급]' : '') + ': ' + body;
    });
    return head + '\n\n' + (lines.length ? lines.join('\n') : '진행 중인 기도제목이 없습니다.');
  }

  async function copyPrayerTopics() {
    // 셀원별 잠금 셀: 셀리더 전체 열기(셀리더 전용 마스터 비밀번호 재인증) 상태가 아니면 클립보드 복사를 실행하지 않는다.
    if (prayerCopyLocked()) {
      toast('전체 기도제목 복사는 셀리더만 가능해요. 상단 ‘셀리더 전체 열기’ 후 이용해 주세요.');
      return;
    }
    var cellIds = S.isAdmin ? cellsInScope(S.scope, S.cell, S.cells) : [S.cellId];
    var rows = prayerRows(cellIds, S.memberFilter, 'ongoing');
    var lockedCount = lockedPrayerCount(cellIds, S.memberFilter, 'ongoing');
    var ok = await copyText(prayerTopicsReport(rows));
    if (lockedCount > 0) {
      toast('잠긴 기도제목 ' + lockedCount + '건은 제외하고 복사했어요. 전체 복사는 셀리더 전체 열기를 먼저 해 주세요.');
    } else if (ok) toast('기도제목이 복사되었어요.');
    else toast('복사하지 못했어요. 다시 눌러 주세요.');
  }

  function markAllFlow() {
    var attMap = S.att[S.date] || {};
    var roster = membersForAttendance(S.members, attMap);
    var others = roster.filter(function (m) { return attMap[m.id] && (attMap[m.id].s === 'online' || attMap[m.id].s === 'absent'); }).length;
    function run() {
      var map = S.att[S.date] || {};
      roster.forEach(function (m) {
        var cur = map[m.id] || { s: null, r: '' };
        map[m.id] = { s: 'present', r: cur.r || '' };
      });
      S.att[S.date] = map;
      saveAttendance();
      toast('모두 출석으로 표시했어요.');
      render();
    }
    if (others === 0) { run(); return; }
    openConfirm({
      title: '모두 출석으로 바꿀까요?',
      description: '온라인·결석으로 표시한 ' + others + '명도 출석으로 바뀝니다.',
      confirmLabel: '전체 출석',
      onConfirm: run
    });
  }

  function resetFlow() {
    openConfirm({
      title: '출석을 초기화할까요?',
      description: formatSunday(S.date) + ' 출석 표시와 결석 사유가 모두 지워집니다. 기도제목은 그대로 있어요.',
      confirmLabel: '초기화',
      destructive: true,
      onConfirm: function () {
        delete S.att[S.date];
        saveAttendance();
        toast('출석을 초기화했어요.');
        render();
      }
    });
  }

  function setStatus(memberId, pressed) {
    var map = S.att[S.date] || {};
    var cur = map[memberId] || { s: null, r: '' };
    var next = nextStatus(cur.s || null, pressed);
    map[memberId] = { s: next, r: cur.r || '' };
    S.att[S.date] = map;
    saveAttendance();
    render();
  }

  function reportForDate(date) {
    // v18: copy-date 복사 버튼. 잠긴 셀에서는 [출석] 내용만 복사하고 기도제목은 포함하지 않는다.
    return dateReportText(date, false);
  }

  async function copyDateReport(date) {
    var ok = await copyText(reportForDate(date));
    if (ok) toast('이 날짜 기록을 복사했어요.');
    else toast('복사하지 못했어요. 다시 눌러 주세요.');
  }

  function askDeleteDate(date) {
    // v18: 잠긴 셀에서 날짜 삭제는 출석만 지우고, 잠긴 기도제목 레코드는 지우지 않는다(셀리더 전체 열기 상태에서만 함께 삭제).
    var prayerLocked = prayerCopyLocked();
    openConfirm({
      title: formatSunday(date) + ' 기록을 삭제할까요?',
      description: prayerLocked
        ? S.cell.leader_name + ' 셀의 이 날짜 출석 기록만 지워져요. 잠긴 기도제목은 지워지지 않아요.'
        : S.cell.leader_name + ' 셀의 이 날짜 출석과 기도제목이 모두 지워지고 되돌릴 수 없어요.',
      confirmLabel: '삭제',
      destructive: true,
      onConfirm: async function () {
        delete S.att[date];
        saveAttendance();
        if (!prayerLocked) {
          var list = S.prayersCache[S.cellId] || [];
          S.prayersCache[S.cellId] = list.filter(function (p) { return prayerWeekOf(p) !== date; });
          saveCellPrayers(S.cellId);
        }
        toast(prayerLocked ? '출석 기록을 삭제했어요. 잠긴 기도제목은 그대로 있어요.' : '기록을 삭제했어요.');
        await afterChange();
      }
    });
  }

  function handleMemberForm(form) {
    var id = form.getAttribute('data-member-form');
    var nameRaw = form.querySelector('[name="name"]').value;
    var yearEl = form.querySelector('[name="year"]');
    var yearRaw = yearEl ? yearEl.value : '';
    var resting = !!form.querySelector('[name="resting"]').checked;
    var phoneEl = form.querySelector('[name="phone"]');
    var errEl = form.querySelector('.error-text');
    var parsed;
    if (hidesBirthYear()) {
      // 출생연도를 쓰지 않는 셀: 이름만 저장하고, 연도가 없다는 이유로 「확인필요」가 붙지 않게 한다.
      var cleaned = String(nameRaw || '').replace(/\?/g, '').trim();
      if (!cleaned) {
        errEl.hidden = false;
        errEl.textContent = '이름을 입력해 주세요.';
        return;
      }
      parsed = { name: cleaned, birth_year: null, needs_check: String(nameRaw || '').indexOf('?') !== -1 };
    } else {
      parsed = parseMemberInput(nameRaw, yearRaw);
      if (!parsed) {
        errEl.hidden = false;
        errEl.textContent = '출생연도는 두 자리(예: 94) 또는 네 자리로 입력해 주세요.';
        return;
      }
    }
    S.roster[id] = { name: parsed.name, birth_year: parsed.birth_year, needs_check: parsed.needs_check, is_resting: resting };
    if (phoneEl) {
      var rawPhone = String(phoneEl.value || '').trim();
      var digits = rawPhone.replace(/[^0-9]/g, '');
      if (rawPhone && !/^[0-9]{9,11}$/.test(digits)) {
        errEl.hidden = false;
        errEl.textContent = '전화번호는 숫자 9~11자리로 입력해 주세요.';
        return;
      }
      S.roster[id].phone = digits.length === 11 ? digits.slice(0, 3) + '-' + digits.slice(3, 7) + '-' + digits.slice(7)
        : (digits.length === 10 ? digits.slice(0, 3) + '-' + digits.slice(3, 6) + '-' + digits.slice(6) : null);
    }
    lsSet(K.roster + S.cellId, S.roster);
    S.members = getMembers(S.cellId);
    S.editingMember = null;
    toast('명단을 저장했어요.');
    afterChange();
  }

  /* ---------------- backup / restore ---------------- */
  function backupFlow() {
    var payload;
    if (S.isAdmin) {
      var data = {};
      S.cells.forEach(function (c) {
        var cid = c.id;
        var att = lsGet(K.att + cid, {});
        var pr = lsGet(K.prayers + cid, []);
        var ro = lsGet(K.roster + cid, {});
        var has = (att && Object.keys(att).length) || (pr && pr.length) || (ro && Object.keys(ro).length);
        if (has) data[String(cid)] = { att: att, prayers: pr, roster: ro };
      });
      payload = { v: 1, scope: 'admin', savedAt: new Date().toISOString(), data: data };
    } else {
      payload = {
        v: 1, scope: 'cell', cellId: S.cellId, savedAt: new Date().toISOString(),
        att: lsGet(K.att + S.cellId, {}), prayers: lsGet(K.prayers + S.cellId, []), roster: lsGet(K.roster + S.cellId, {})
      };
    }
    var text = JSON.stringify(payload);
    sheetPayload = text;
    openSheet({
      title: '데이터 백업 (JSON)',
      html: '<p class="sheet-desc">이 기기에 저장된 기록 그대로예요. 기도제목 본문은 암호화된 상태로 들어 있어요. 복사해서 안전한 곳에 보관하세요.</p>' +
        '<textarea class="input code" id="backupText" readonly>' + esc(text) + '</textarea>' +
        '<div class="sheet-actions">' +
          '<button type="button" class="btn btn-secondary" data-act="sheet-close">닫기</button>' +
          '<button type="button" class="btn btn-primary" data-act="copy-backup">' + ic('copy') + '복사</button>' +
        '</div>'
    });
  }

  function restoreFlow() {
    openSheet({
      title: '데이터 복원 (JSON)',
      html: '<p class="sheet-desc">백업한 JSON을 붙여넣고 적용하면 이 기기의 기록을 덮어써요.</p>' +
        '<form id="restoreForm">' +
          '<textarea class="input code" id="restoreText" placeholder="{...}"></textarea>' +
          '<p class="error-text" id="restoreError" hidden></p>' +
          '<div class="sheet-actions" style="margin-top:8px">' +
            '<button type="button" class="btn btn-secondary" data-act="sheet-close">취소</button>' +
            '<button type="submit" class="btn btn-primary">적용</button>' +
          '</div>' +
        '</form>'
    });
  }

  async function handleRestore(form) {
    var text = form.querySelector('#restoreText').value.trim();
    var errEl = form.querySelector('#restoreError');
    function fail(m) { errEl.hidden = false; errEl.textContent = m; }
    var payload;
    try { payload = JSON.parse(text); } catch (e) { fail('JSON을 읽을 수 없어요. 백업 내용을 그대로 붙여넣어 주세요.'); return; }
    if (!payload || payload.v !== 1) { fail('이 앱의 백업 형식이 아니에요.'); return; }
    if (typeof payload.att !== 'object' && payload.scope !== 'admin') { fail('백업 내용이 올바르지 않아요.'); return; }
    var touched = [];
    function applyCell(cid, att, pr, ro) {
      if (att && typeof att === 'object' && !Array.isArray(att)) lsSet(K.att + cid, att);
      if (Array.isArray(pr)) lsSet(K.prayers + cid, pr);
      if (ro && typeof ro === 'object' && !Array.isArray(ro)) lsSet(K.roster + cid, ro);
      delete S.prayersCache[cid];
      touched.push(cid);
    }
    if (payload.scope === 'admin') {
      if (!S.isAdmin) { fail('관리자 백업은 관리자로 입장했을 때만 복원할 수 있어요.'); return; }
      var data = payload.data || {};
      Object.keys(data).forEach(function (k) {
        var cid = Number(k);
        if (!cellOf(cid)) return;
        var d = data[k] || {};
        applyCell(cid, d.att, d.prayers, d.roster);
      });
    } else {
      var cid2 = Number(payload.cellId);
      if (!cid2 || !cellOf(cid2)) { fail('백업의 셀 정보를 찾을 수 없어요.'); return; }
      if (!S.isAdmin && cid2 !== S.cellId) { fail('이 셀의 백업만 복원할 수 있어요.'); return; }
      applyCell(cid2, payload.att, payload.prayers, payload.roster);
    }
    closeSheet();
    if (touched.indexOf(S.cellId) !== -1) {
      await openCell(S.cellId);
    }
    await afterChange();
    toast('데이터를 복원했어요.');
  }

  // v17: 일반 셀 입장에서 헤더의 '셀 변경' 버튼 — 확인 후 입장 화면으로 돌아가 다른 셀 비밀번호를 받는다.
  // 기기에 저장된 출석·기도제목(localStorage)은 logout()이 건드리지 않으므로 그대로 남는다. 보내지 않은 입력은 먼저 저장한다.
  function askSwitchCell() {
    openConfirm({
      title: '다른 셀을 선택할까요?',
      description: '입장 화면으로 돌아가요. 다른 셀의 공통 비밀번호를 입력하면 그 셀로 들어가요. 이 기기에 저장한 출석·기도제목은 지워지지 않고 그대로 남아요.',
      confirmLabel: '셀 변경',
      onConfirm: function () {
        if (saveAttTimer) { clearTimeout(saveAttTimer); saveAttTimer = null; saveAttendance(); }
        flushAllCardPrayers().then(function () { logout(false); }, function () { logout(false); });
      }
    });
  }

  function askLogout() {
    openConfirm({
      title: '로그아웃할까요?',
      description: '이 기기의 입장 세션이 지워지고 비밀번호 화면으로 돌아가요. 저장한 출석·기도제목은 그대로 남아요.',
      confirmLabel: '로그아웃',
      onConfirm: function () { logout(false); }
    });
  }

  function refreshSunday() {
    if (!S.session) return;
    var ts = attendanceSunday();
    var rerender = false;
    if (S.date === S.lastSunday && S.date !== ts) {
      S.date = ts;
      if (S.tab === 'attendance' || S.tab === 'combined') rerender = true;
    }
    S.lastSunday = ts;
    var us = upcomingSunday();
    if (S.lastPrayerAnchor && S.prayerDate === S.lastPrayerAnchor && us !== S.lastPrayerAnchor) {
      S.prayerDate = us;
      if (prayerWeeksEnabled()) {
        // prayer_weeks 셀은 출석 탭 주일도 같이 넘어간다.
        if (S.date === S.lastSunday && S.date !== us) S.date = us;
        if (S.tab === 'attendance' || S.tab === 'prayer' || S.tab === 'combined') rerender = true;
      }
    }
    S.lastPrayerAnchor = us;
    if (rerender) render();
  }

  /* ---------------- v12+: 기도제목 개별 잠금 모달/해제/잠금 (v21: 4자리 숫자 개인/4자리 숫자 셀리더 전용 분리·지수 백오프) ---------------- */
  // 오답 지수 백오프(ms): 3회 5초 → 4회 15초 → 5회 30초 → 6회 이상 60초. 연속 오답 수는 성공하면 초기화.
  function backoffMs(n) {
    if (n >= 6) return 60000;
    if (n === 5) return 30000;
    if (n === 4) return 15000;
    if (n === 3) return 5000;
    return 0;
  }
  function unlockBackoffSnapshot() {
    var b = lsGet(K.unlockBackoff, null);
    if (!b || typeof b !== 'object') b = { n: 0, until: 0 };
    if (typeof b.n !== 'number' || b.n < 0) b.n = 0;
    if (typeof b.until !== 'number' || b.until < 0) b.until = 0;
    // 잠금이 풀려도 연속 오답 횟수는 유지한다(다시 틀리면 한 단계 더 길게).
    if (b.until && b.until <= Date.now()) b.until = 0;
    return b;
  }
  function unlockWaitSec() {
    var b = unlockBackoffSnapshot();
    var ms = b.until - Date.now();
    return ms > 0 ? Math.ceil(ms / 1000) : 0;
  }
  function stopUnlockTimer() { if (unlockTimer) { clearInterval(unlockTimer); unlockTimer = null; } }
  function unlockBackoffTick() {
    var form = document.getElementById('unlockForm');
    if (!form) { stopUnlockTimer(); return; }
    var input = form.querySelector('#unlockPin');
    var btn = form.querySelector('#unlockSubmit');
    var errEl = form.querySelector('#unlockError');
    var left = unlockWaitSec();
    if (left > 0) {
      if (input) input.disabled = true;
      if (btn) { btn.disabled = true; btn.textContent = '잠시 후 (' + left + '초)'; }
      if (errEl) { errEl.hidden = false; errEl.textContent = '비밀번호를 여러 번 틀렸어요. ' + left + '초 뒤에 다시 시도해 주세요.'; }
    } else {
      stopUnlockTimer();
      if (input) { input.disabled = false; try { input.focus(); } catch (e) {} }
      if (btn) { btn.disabled = false; btn.textContent = '열기'; }
      if (errEl && !errEl.hidden && errEl.textContent.indexOf('초 뒤에') !== -1) { errEl.hidden = true; errEl.textContent = ''; }
    }
  }
  function startUnlockBackoff() {
    unlockBackoffTick();
    if (unlockWaitSec() > 0 && !unlockTimer) unlockTimer = setInterval(unlockBackoffTick, 250);
  }
  function openUnlockModal(kind, memberId) {
    var isLeader = kind === 'leader';
    var m = isLeader ? null : memberOfCell(memberId);
    var dn = m ? displayName(m) : '';
    var title = isLeader ? '셀리더 전용 인증' : dn + ' 님 기도제목 잠금 해제';
    var desc = isLeader
      ? '셀리더 전용 4자리 숫자 비밀번호를 입력해 주세요. 셀 공통 입장 비밀번호와는 다른 비밀번호예요.'
      : '본인 전용 4자리 숫자 비밀번호를 입력해 주세요.';
    var html = '<form id="unlockForm" data-kind="' + (isLeader ? 'leader' : 'member') + '" data-id="' + esc(isLeader ? '' : memberId) + '" novalidate autocomplete="off">' +
      '<p class="sheet-desc">' + esc(desc) + '</p>' +
      '<label for="unlockPin" class="gate-label">' + (isLeader ? '셀리더 전용 마스터 비밀번호' : '본인 전용 비밀번호') + '</label>' +
      '<div class="pw-wrap">' +
        '<input id="unlockPin" name="pin" class="input pw-input" type="password" inputmode="numeric" pattern="[0-9]*" enterkeyhint="done" maxlength="4" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" aria-describedby="unlockError" aria-invalid="false" placeholder="4자리 숫자 비밀번호">' +
        '<button type="button" id="unlockEye" class="btn btn-ghost icon-btn pw-eye" aria-label="비밀번호 보기">' + ic('eye') + '</button>' +
      '</div>' +
      '<p class="error-text" id="unlockError" role="alert" hidden></p>' +
      '<div class="sheet-actions">' +
        '<button type="button" class="btn btn-secondary" data-act="sheet-close">취소</button>' +
        '<button type="submit" id="unlockSubmit" class="btn btn-primary">열기</button>' +
      '</div>' +
    '</form>';
    openSheet({ title: title, html: html });
    var field = document.getElementById('unlockPin');
    var eye = document.getElementById('unlockEye');
    var visible = false;
    if (eye && field) {
      eye.addEventListener('click', function () {
        visible = !visible;
        field.type = visible ? 'text' : 'password';
        eye.setAttribute('aria-label', visible ? '비밀번호 숨기기' : '비밀번호 보기');
        eye.innerHTML = ic(visible ? 'eye-off' : 'eye');
        try { field.focus(); } catch (e) {}
      });
    }
    stopUnlockTimer();
    startUnlockBackoff();
    if (unlockWaitSec() === 0) setTimeout(function () { var el = document.getElementById('unlockPin'); if (el && !el.disabled) { try { el.focus(); } catch (e) {} } }, 60);
  }

  async function handleUnlockSubmit(form) {
    var kind = form.getAttribute('data-kind');
    var memberId = form.getAttribute('data-id');
    var input = form.querySelector('#unlockPin');
    var errEl = form.querySelector('#unlockError');
    var btn = form.querySelector('#unlockSubmit');
    if (unlockWaitSec() > 0) { startUnlockBackoff(); return; }
    var pin = String(input.value || '');
    function fail(msg) {
      if (errEl) { errEl.hidden = false; errEl.textContent = msg; }
      if (input) {
        input.setAttribute('aria-invalid', 'true');
        input.classList.remove('is-shake');
        void input.offsetWidth;
        input.classList.add('is-shake');
        input.value = '';
        try { input.focus(); } catch (e) {}
      }
      if (btn) { btn.disabled = false; btn.textContent = '열기'; }
    }
    function wrong() {
      var b = unlockBackoffSnapshot();
      b.n = (b.n || 0) + 1;
      var ms = backoffMs(b.n);
      if (ms > 0) b.until = Date.now() + ms;
      lsSet(K.unlockBackoff, b);
      fail('비밀번호가 맞지 않아요. 다시 입력해 주세요.');
      if (ms > 0) startUnlockBackoff();
    }
    if (!isFourDigits(pin)) { fail('비밀번호는 4자리 숫자예요. 다시 확인해 주세요.'); return; }
    if (btn) { btn.disabled = true; btn.textContent = '확인 중…'; }
    if (kind === 'leader') {
      var okL = await unlockAllWithLeader(pin);
      if (!okL) { wrong(); return; }
      lsDel(K.unlockBackoff);
      closeSheet();
      render();
      toast(S.members.length + '명 기도제목 잠금을 모두 해제했어요.');
      return;
    }
    var ok = await unlockMemberWithPin(memberId, pin);
    if (!ok) { wrong(); return; }
    lsDel(K.unlockBackoff);
    closeSheet();
    render();
    var m = memberOfCell(memberId);
    toast((m ? displayName(m) + ' 님' : '본인') + ' 기도제목 잠금을 해제했어요.');
  }

  async function lockMember(memberId) {
    await flushCardPrayer(memberId);
    delete S.memberKeys[memberId];
    delete S.unlockSrc[memberId];
    if (S.leaderUnlocked && !S.members.some(function (m) { return !!S.memberKeys[m.id]; })) S.leaderUnlocked = false;
    purgeMemberContent(memberId);
    render();
    toast('기도제목을 다시 잠갔어요.');
  }

  async function lockAllPrayers() {
    await flushAllCardPrayers();
    S.memberKeys = {};
    S.unlockSrc = {};
    S.leaderUnlocked = false;
    var list = S.prayersCache[S.cellId] || [];
    for (var i = 0; i < list.length; i++) list[i].content = '';
    render();
    toast('기도제목을 모두 잠갔어요.');
  }

  /* ---------------- v21: 개인 기도제목 4자리 비밀번호 변경(이 기기에서만) ---------------- */
  // 서버가 없는 오프라인 앱이라 바꾼 비밀번호는 이 기기의 localStorage(dc.v1.pw_override.{셀}.{셀원})에만 저장한다.
  //  - 저장 내용은 새 독립 salt 16B + PBKDF2-SHA256 600,000회로 다시 래핑한 memberKey(AES-256-GCM)뿐(평문 비번·memberKey 없음).
  //  - 번들의 wrap.leader 는 건드리지 않으니 셀리더 마스터 비밀번호 열람 권한은 그대로다.
  //  - memberKey 자체는 그대로라 기존에 이 기기에 저장된 기도제목 암호문(m1:...)도 100% 복호화된다.
  function openPinChangeModal(memberId) {
    if (!prayerLockEnabled()) { toast('기도제목 잠금을 쓰는 셀에서만 바꿀 수 있어요.'); return; }
    var preselect = memberId || '';
    if (!preselect) {
      // 이미 열려 있는 셀원이 있으면 그 사람을 기본 선택한다(본인 비번으로 연 사람 우선).
      var opened = S.members.filter(function (m) { return !!S.memberKeys[m.id]; });
      if (opened.length) {
        opened.sort(function (a, b) { return (S.unlockSrc[a.id] === 'pin' ? 0 : 1) - (S.unlockSrc[b.id] === 'pin' ? 0 : 1); });
        preselect = opened[0].id;
      }
    }
    if (preselect && !memberOfCell(preselect)) preselect = '';
    var opts = '<option value="">셀원을 선택해 주세요</option>' + S.members.map(function (m) {
      var dn = displayName(m);
      return '<option value="' + esc(m.id) + '"' + (m.id === preselect ? ' selected' : '') + '>' + esc(dn) + (m.is_leader ? ' (셀리더)' : '') + '</option>';
    }).join('');
    var attrs = ' inputmode="numeric" pattern="[0-9]*" maxlength="4" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" class="input pw-input" type="password"';
    var html = '<form id="pinChangeForm" novalidate autocomplete="off">' +
      '<p class="sheet-desc">기도제목 잠금에 쓰는 본인 4자리 숫자 비밀번호를 바꿔요.</p>' +
      '<label class="field">셀원<select class="input" id="pc-member" name="member">' + opts + '</select></label>' +
      '<label class="field">현재 4자리 비밀번호<input id="pc-current" name="current"' + attrs + ' enterkeyhint="next" placeholder="현재 4자리 숫자"></label>' +
      '<label class="field">새 4자리 비밀번호<input id="pc-new" name="new"' + attrs + ' enterkeyhint="next" placeholder="새 4자리 숫자"></label>' +
      '<label class="field">새 비밀번호 확인<input id="pc-confirm" name="confirm"' + attrs + ' enterkeyhint="done" placeholder="새 4자리 숫자 한 번 더"></label>' +
      '<div id="pc-override-box" class="pc-override" hidden>' +
        '<p id="pc-override-note" class="tiny muted"></p>' +
        '<button type="button" id="pcReset" class="btn btn-outline" data-act="reset-pin-override">초기 번호로 되돌리기</button>' +
      '</div>' +
      '<p class="tiny muted">서버가 없는 오프라인 앱이라 변경한 비밀번호는 이 기기에서만 적용돼요. 셀리더 비밀번호는 그대로라 셀리더는 계속 셀 전체 기도제목을 열 수 있어요.</p>' +
      '<p class="error-text" id="pc-error" role="alert" hidden></p>' +
      '<div class="sheet-actions">' +
        '<button type="button" class="btn btn-secondary" data-act="sheet-close">취소</button>' +
        '<button type="submit" class="btn btn-primary" id="pcSubmit">비밀번호 변경</button>' +
      '</div>' +
    '</form>';
    openSheet({ title: '내 기도제목 비밀번호 변경', html: html });
    updatePinOverrideUI();
    setTimeout(function () {
      var sel = document.getElementById('pc-member');
      var focusEl = (sel && sel.value) ? document.getElementById('pc-current') : sel;
      if (focusEl) { try { focusEl.focus(); } catch (e) {} }
    }, 60);
  }
  function updatePinOverrideUI() {
    var form = document.getElementById('pinChangeForm');
    if (!form) return;
    var sel = form.querySelector('#pc-member');
    var box = form.querySelector('#pc-override-box');
    var note = form.querySelector('#pc-override-note');
    if (!box) return;
    var mid = sel ? sel.value : '';
    if (mid && hasPwOverride(mid)) {
      box.hidden = false;
      if (note) note.textContent = '이 기기에서 바꾼 비밀번호를 쓰고 있어요.';
    } else {
      box.hidden = true;
    }
  }
  // 비밀번호 오답 카운트·지수 백오프(잠금 해제 모달과 같은 기준: 3회 5초 → 4회 15초 → 5회 30초 → 6회+ 60초).
  function recordPinBackoff() {
    var b = unlockBackoffSnapshot();
    b.n = (b.n || 0) + 1;
    var ms = backoffMs(b.n);
    if (ms > 0) b.until = Date.now() + ms;
    lsSet(K.unlockBackoff, b);
    return ms;
  }
  async function handlePinChange(form) {
    var errEl = form.querySelector('#pc-error');
    var btn = form.querySelector('#pcSubmit');
    var sel = form.querySelector('#pc-member');
    var curEl = form.querySelector('#pc-current');
    var newEl = form.querySelector('#pc-new');
    var cfmEl = form.querySelector('#pc-confirm');
    function fail(msg) {
      if (errEl) { errEl.hidden = false; errEl.textContent = msg; }
      if (btn) { btn.disabled = false; btn.textContent = '비밀번호 변경'; }
    }
    if (errEl) { errEl.hidden = true; errEl.textContent = ''; }
    var memberId = sel ? sel.value : '';
    if (!memberId) { fail('셀원을 선택해 주세요.'); return; }
    if (!memberOfCell(memberId)) { fail('셀원을 찾을 수 없어요.'); return; }
    var left = unlockWaitSec();
    if (left > 0) { fail('비밀번호를 여러 번 틀렸어요. ' + left + '초 뒤에 다시 시도해 주세요.'); return; }
    var cur = String(curEl.value || '');
    var np = String(newEl.value || '');
    var cf = String(cfmEl.value || '');
    if (!isFourDigits(cur)) { fail('현재 4자리 숫자 비밀번호를 입력해 주세요.'); return; }
    if (!isFourDigits(np)) { fail('새 비밀번호는 4자리 숫자로 정해 주세요.'); return; }
    if (np !== cf) { fail('새 비밀번호 두 칸이 서로 달라요. 다시 확인해 주세요.'); return; }
    if (np === cur) { fail('지금 쓰는 비밀번호와 다른 번호로 정해 주세요.'); return; }
    if (btn) { btn.disabled = true; btn.textContent = '변경 중…'; }
    var raw = await verifyPinForMemberKey(memberId, cur);
    if (!raw || raw.length !== 32) {
      var ms = recordPinBackoff();
      if (curEl) { curEl.value = ''; try { curEl.focus(); } catch (e) {} }
      if (ms > 0) fail('현재 비밀번호가 맞지 않아요. ' + Math.ceil(ms / 1000) + '초 뒤에 다시 시도해 주세요.');
      else fail('현재 비밀번호가 맞지 않아요. 다시 확인해 주세요.');
      return;
    }
    var iter = (S.prayerLock && S.prayerLock.iter) || ITER;
    try {
      var salt = new Uint8Array(16); crypto.getRandomValues(salt);
      var iv = new Uint8Array(12); crypto.getRandomValues(iv);
      var bits = await deriveBits(np, bufToB64(salt), iter);
      var key = await crypto.subtle.importKey('raw', bits, { name: 'AES-GCM' }, false, ['encrypt']);
      var ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, raw));
      var rec = { v: 1, iter: iter, s: bufToB64(salt), i: bufToB64(iv), c: bufToB64(ct), at: Date.now() };
      if (!lsSet(pwOverrideKey(S.cellId, memberId), rec)) { fail('저장하지 못했어요. 기기 저장소를 확인해 주세요.'); return; }
    } catch (e) {
      fail('비밀번호를 바꾸지 못했어요. 다시 시도해 주세요.');
      return;
    }
    lsDel(K.unlockBackoff);
    closeSheet();
    render();
    toast('기도제목 비밀번호를 바꿨어요. 이 기기에서만 적용돼요.');
  }
  async function resetPinOverrideFromForm() {
    var form = document.getElementById('pinChangeForm');
    if (!form) return;
    var errEl = form.querySelector('#pc-error');
    var sel = form.querySelector('#pc-member');
    var curEl = form.querySelector('#pc-current');
    function fail(msg) { if (errEl) { errEl.hidden = false; errEl.textContent = msg; } }
    if (errEl) { errEl.hidden = true; errEl.textContent = ''; }
    var memberId = sel ? sel.value : '';
    if (!memberId) { fail('셀원을 선택해 주세요.'); return; }
    if (!hasPwOverride(memberId)) { fail('이 기기에서 바꾼 비밀번호가 없어요.'); return; }
    var left = unlockWaitSec();
    if (left > 0) { fail('비밀번호를 여러 번 틀렸어요. ' + left + '초 뒤에 다시 시도해 주세요.'); return; }
    var cur = String(curEl.value || '');
    if (!isFourDigits(cur)) { fail('지금 쓰는 4자리 비밀번호를 먼저 입력해 주세요.'); return; }
    var raw = await verifyPinForMemberKey(memberId, cur);
    if (!raw || raw.length !== 32) {
      var ms = recordPinBackoff();
      if (curEl) { curEl.value = ''; try { curEl.focus(); } catch (e) {} }
      if (ms > 0) fail('현재 비밀번호가 맞지 않아요. ' + Math.ceil(ms / 1000) + '초 뒤에 다시 시도해 주세요.');
      else fail('현재 비밀번호가 맞지 않아요. 다시 확인해 주세요.');
      return;
    }
    lsDel(K.unlockBackoff);
    openConfirm({
      title: '초기 번호로 되돌릴까요?',
      description: '이 기기에서 바꾼 비밀번호를 지우고 처음 받은 4자리 번호로 되돌려요. 처음 받은 번호를 알아야 열 수 있어요.',
      confirmLabel: '되돌리기',
      onConfirm: function () {
        lsDel(pwOverrideKey(S.cellId, memberId));
        render();
        toast('처음 받은 4자리 번호로 되돌렸어요.');
      }
    });
  }

  /* ======================================================================
   *  EVENT DELEGATION
   * ====================================================================== */
  function onClick(e) {
    var el = e.target.closest ? e.target.closest('[data-act], [data-tab]') : null;
    if (!el) return;
    if (el.hasAttribute('data-tab')) { switchTab(el.getAttribute('data-tab')); return; }
    var act = el.getAttribute('data-act');
    switch (act) {
      case 'sheet-overlay':
      case 'sheet-close':
        closeSheet(); break;
      case 'confirm-no':
        closeSheet(); break;
      case 'confirm-yes': {
        var req = sheetPayload;
        closeSheet();
        if (req && typeof req.onConfirm === 'function') req.onConfirm();
        break;
      }
      case 'gate-open-picker': openGatePicker(); break;
      case 'gate-pick-cell': selectGateCell(el.getAttribute('data-cell')); break;
      case 'gate-pick-admin': selectGateCell('admin'); break;
      case 'prev-week': S.date = addWeeks(S.date, -1); if (prayerWeeksEnabled()) S.prayerDate = S.date; render(); break;
      case 'next-week': S.date = addWeeks(S.date, 1); if (prayerWeeksEnabled()) S.prayerDate = S.date; render(); break;
      case 'this-week': S.date = attendanceSunday(); if (prayerWeeksEnabled()) S.prayerDate = S.date; render(); break;
      case 'prayer-prev-week': S.prayerDate = addWeeks(S.prayerDate, -1); if (prayerWeeksEnabled()) S.date = S.prayerDate; render(); break;
      case 'prayer-next-week': S.prayerDate = addWeeks(S.prayerDate, 1); if (prayerWeeksEnabled()) S.date = S.prayerDate; render(); break;
      case 'prayer-this-week': S.prayerDate = upcomingSunday(); if (prayerWeeksEnabled()) S.date = S.prayerDate; render(); break;
      case 'copy-prayer-topics': copyPrayerTopics(); break;
      case 'carry-attendance': carryAttendance(); break;
      case 'carry-prayer': carryPrayer(); break;
      case 'status': setStatus(el.getAttribute('data-id'), el.getAttribute('data-status')); break;
      case 'mark-all': markAllFlow(); break;
      case 'reset': resetFlow(); break;
      case 'copy-report': copyAttendanceReport(); break;
      case 'scope': S.scope = el.getAttribute('data-scope'); S.memberFilter = null; S.showAnswered = false; afterChange(); break;
      case 'member': {
        var mid = el.getAttribute('data-id') || '';
        S.memberFilter = (!mid || S.memberFilter === mid) ? null : mid;
        render(); break;
      }
      case 'toggle-answered': S.showAnswered = !S.showAnswered; render(); break;
      case 'add-prayer': openPrayerForm('new', null); break;
      case 'edit-prayer': { var p = findPrayerById(el.getAttribute('data-id')); if (p && isPrayerReadable(p)) openPrayerForm('edit', p); else if (p) toast('잠긴 기도제목은 셀리더만 수정할 수 있어요.'); break; }
      case 'toggle-prayer': togglePrayer(el.getAttribute('data-id')); break;
      case 'card-answer': answerCardPrayer(el.getAttribute('data-id')); break;
      case 'unlock-member': openUnlockModal('member', el.getAttribute('data-id')); break;
      case 'lock-member': lockMember(el.getAttribute('data-id')); break;
      case 'change-pin': openPinChangeModal(el.getAttribute('data-id') || ''); break;
      case 'reset-pin-override': resetPinOverrideFromForm(); break;
      case 'leader-unlock': openUnlockModal('leader', ''); break;
      case 'leader-lock': lockAllPrayers(); break;
      case 'delete-prayer': askDeletePrayer(el.getAttribute('data-id')); break;
      case 'copy-list': copyPrayerList(); break;
      case 'cell-picker': openCellPicker(); break;
      case 'switch-cell': askSwitchCell(); break;
      case 'pick-cell': changeCell(Number(el.getAttribute('data-cell'))); break;
      case 'toggle-date': { var d = el.getAttribute('data-date'); S.openDate = S.openDate === d ? null : d; render(); break; }
      case 'copy-date': copyDateReport(el.getAttribute('data-date')); break;
      case 'edit-date': S.date = el.getAttribute('data-date'); if (prayerWeeksEnabled()) S.prayerDate = S.date; S.tab = 'attendance'; render(); window.scrollTo(0, 0); break;
      case 'delete-date': askDeleteDate(el.getAttribute('data-date')); break;
      case 'edit-member': S.editingMember = el.getAttribute('data-id'); render(); break;
      case 'cancel-member': S.editingMember = null; render(); break;
      case 'backup': backupFlow(); break;
      case 'restore': restoreFlow(); break;
      case 'copy-backup': {
        var bt = document.getElementById('backupText');
        if (bt) copyText(bt.value).then(function (ok) { if (ok) toast('백업 JSON을 복사했어요.'); else toast('복사하지 못했어요. 다시 눌러 주세요.'); });
        break;
      }
      case 'logout': askLogout(); break;
      default: break;
    }
  }

  function onSubmit(e) {
    var f = e.target;
    if (!f || !f.id && !f.getAttribute) return;
    if (f.id === 'gateForm') { onGateSubmit(e); return; }
    if (f.id === 'unlockForm') { e.preventDefault(); handleUnlockSubmit(f); return; }
    if (f.id === 'pinChangeForm') { e.preventDefault(); handlePinChange(f); return; }
    if (f.id === 'prayerForm') { e.preventDefault(); handlePrayerForm(f); return; }
    if (f.getAttribute && f.getAttribute('data-member-form')) { e.preventDefault(); handleMemberForm(f); return; }
    if (f.id === 'restoreForm') { e.preventDefault(); handleRestore(f); return; }
  }

  function onInput(e) {
    var t = e.target;
    if (!t || !t.getAttribute) return;
    if (t.id === 'cellSearch') {
      var cl = document.getElementById('cellList');
      if (cl && gate) cl.innerHTML = gatePickerListHTML(t.value);
      return;
    }
    if (t.id === 'unlockPin') {
      // v15+: 영문·숫자·특수문자 비밀번호를 그대로 받는다(숫자만 남기던 처리 제거). v21: 비밀번호는 4자리 숫자.
      var uerr = document.getElementById('unlockError');
      if (uerr && !uerr.hidden && unlockWaitSec() === 0) { uerr.hidden = true; uerr.textContent = ''; }
      return;
    }
    if (t.id === 'pc-current' || t.id === 'pc-new' || t.id === 'pc-confirm') {
      var perr = document.getElementById('pc-error');
      if (perr && !perr.hidden) { perr.hidden = true; perr.textContent = ''; }
      return;
    }
    var mid = t.getAttribute('data-reason');
    if (mid) {
      var map = S.att[S.date] || (S.att[S.date] = {});
      var cur = map[mid] || { s: 'absent', r: '' };
      cur.r = t.value;
      map[mid] = cur;
      S.att[S.date] = map;
      if (saveAttTimer) clearTimeout(saveAttTimer);
      saveAttTimer = setTimeout(function () { saveAttendance(); }, 250);
    }
    var nid = t.getAttribute('data-note');
    if (nid) {
      // 카드형 출석의 특이사항도 같은 자리(att[날짜][셀원].r)에 저장한다(기존 결석 사유와 호환).
      var nmap = S.att[S.date] || (S.att[S.date] = {});
      var ncur = nmap[nid] || { s: null, r: '' };
      ncur.r = t.value;
      nmap[nid] = ncur;
      S.att[S.date] = nmap;
      if (saveAttTimer) clearTimeout(saveAttTimer);
      saveAttTimer = setTimeout(function () { saveAttendance(); }, 250);
    }
    var pid = t.getAttribute('data-card-prayer');
    if (pid) {
      cardPrayerPending[pid] = t.value;
      if (cardPrayerTimers[pid]) clearTimeout(cardPrayerTimers[pid]);
      cardPrayerTimers[pid] = setTimeout(function () { flushCardPrayer(pid); }, 450);
      // 내용이 있을 때만 카드의 '응답 완료' 버튼을 보여 준다(재렌더 없이 바로 반영).
      var card = t.closest ? t.closest('.member-card') : null;
      var ansBtn = card ? card.querySelector('.mc-answer') : null;
      if (ansBtn) ansBtn.hidden = !String(t.value || '').trim();
    }
  }
  function onChange(e) {
    var t = e.target;
    if (!t || !t.getAttribute) return;
    if (t.id === 'pc-member') {
      var pf = document.getElementById('pinChangeForm');
      if (pf) {
        var pes = pf.querySelectorAll('#pc-current, #pc-new, #pc-confirm');
        for (var pi = 0; pi < pes.length; pi++) pes[pi].value = '';
        var perr = pf.querySelector('#pc-error');
        if (perr) { perr.hidden = true; perr.textContent = ''; }
        updatePinOverrideUI();
      }
    }
    if (t.getAttribute('data-reason') != null || t.getAttribute('data-note') != null) saveAttendance();
    var uid = t.getAttribute('data-urgent');
    if (uid != null) toggleCardUrgent(uid, !!t.checked);
  }

  document.addEventListener('click', onClick);
  document.addEventListener('submit', onSubmit);
  document.addEventListener('input', onInput);
  document.addEventListener('change', onChange);
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && document.getElementById('sheet-root').firstChild) closeSheet();
  });
  document.addEventListener('visibilitychange', function () { if (!document.hidden) refreshSunday(); });
  window.addEventListener('focus', refreshSunday);
  window.addEventListener('hashchange', function () {
    if (!S.session) return;
    applyInitialTabFromLocation();
    render();
  });

  // Android 뒤로가기: 열린 시트가 있으면 닫고 true
  window.__onBack = function () {
    var root = document.getElementById('sheet-root');
    if (root && root.firstChild) { closeSheet(); return true; }
    return false;
  };

  // 검증용(읽기 전용) 상태 요약 — 개인정보(이름·기도제목)는 담지 않는다
  window.__dcState = function () {
    return {
      locked: !S.session,
      gateSelected: gate ? gate.selected : null,
      session: S.session ? { r: S.session.r, c: S.session.c, exp: S.session.exp } : null,
      isAdmin: !!S.isAdmin,
      cellId: S.cellId || null,
      cells: S.cells.map(function (c) { return c.id; }),
      memberCount: S.members.length,
      tab: S.tab,
      date: S.date,
      scope: S.scope,
      memberFilter: S.memberFilter,
      prayerCount: (S.prayers || []).length,
      attDates: Object.keys(S.att),
      prayerLock: prayerLockEnabled(),
      unlockedMembers: S.members.filter(function (m) { return !!S.memberKeys[m.id]; }).map(function (m) { return m.id; }),
      leaderUnlocked: !!S.leaderUnlocked
    };
  };

  // 세션 만료 감시(앱이 열려 있는 동안에도)
  setInterval(function () {
    if (S.session && Date.now() > S.session.exp) logout(true);
  }, 10000);

  /* ---------------- boot ---------------- */
  async function boot() {
    var saved = lsGet(K.session, null);
    if (saved && saved.exp > Date.now() && saved.k && (saved.r === 'admin' || (saved.r === 'cell' && B.cells[String(saved.c)]))) {
      try {
        var bits = b64ToBuf(saved.k).buffer;
        var entry = saved.r === 'admin' ? B.admin : B.cells[String(saved.c)];
        var text = await decryptEntry(bits, entry);
        var plain = JSON.parse(text);
        if ((plain.t === 'admin') !== (saved.r === 'admin')) throw new Error('kind');
        if (saved.r === 'cell' && plain.cell.id !== saved.c) throw new Error('cell');
        await openSession(plain, saved);
        return;
      } catch (e) {
        lsDel(K.session);
      }
    } else if (saved) {
      lsDel(K.session);
    }
    S.session = null;
    render();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
