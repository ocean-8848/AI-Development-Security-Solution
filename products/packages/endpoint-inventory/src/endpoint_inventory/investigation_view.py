"""K02 Read-only fleet investigation, rendered locally without scripts."""
from collections import Counter
from urllib.parse import urlencode

from jinja2 import Environment

from .snapshot_history import dashboard
from .snapshot_inventory import CODE, needs_review

VIEWS = {'assets': '资产明细', 'risks': '风险中心', 'components': '组件检查', 'models': '模型服务', 'devices': '终端覆盖', 'changes': '批次变化', 'tickets': '整改工单', 'history': '盘点趋势'}
STATUS = {'denied': '禁止', 'review': '待核实', 'approved': '已批准'}
COVER = {'complete': '完整', 'partial': '部分', 'unsupported': '不支持', 'missing': '未报'}
RESULT = {None: '待复测', 'verified': '复测通过', 'unknown': '待补查', 'stale': '无新批次', 'present': '仍存在'}


def url(**params):
    return '/fleet?' + urlencode({k: v for k, v in params.items() if v not in ('', None)})


def render(params, console=False):
    """`console`: the page is part of the security dashboard, so it gets a link back."""
    selected = params.get('batch') or None
    try:
        d = dashboard(int(selected) if selected else None)
    except (LookupError, ValueError, OverflowError):
        return '<meta charset="utf-8">批次不存在。<a href="/fleet">返回最新批次</a>'
    if not d['batch']:
        return '<meta charset="utf-8"><h1>资产分析中心</h1>尚未导入。请用 endpoint-inventory fleet &lt;盘点文件&gt; --observed &lt;采集时间&gt; 保存首批盘点。'
    view = params.get('view', 'assets')
    if view not in VIEWS:
        view = 'assets'
    query = params.get('q', '').strip()[:120]
    coverage = params.get('coverage', '') if view in ('assets', 'devices') else ''
    status = params.get('status', '') if view in ('assets','models') else ''
    devices, assets = d['devices'], d['observations']
    counts = Counter(a['device'] for a in assets)
    risks = Counter(a['device'] for a in assets if needs_review(a))
    rows = []

    def add(cells, link=None):
        if query.casefold() in ' '.join(map(str, cells)).casefold():
            rows.append((cells, link))

    if view == 'assets':
        heads = ['资产与版本', '设备', '用户代号', '客户端', '观察来源', '覆盖', '策略', '涉及设备数']
        for a in assets:
            device, key = a['device'], a['key']
            if (coverage and devices[device] != coverage) or (status and a['status'] != status):
                continue
            if params.get('asset') and key != params['asset']:
                continue
            if params.get('device') and device != params['device']:
                continue
            add([key, device, a.get('user') or '—', a['client'],
                 {'desktop':'桌面应用','cli':'命令行','trace':'仅配置痕迹','local':'指定组件','config':'模型配置','fleet':'Fleet 的结果'}.get(a.get('source'),'导入'), COVER[devices[device]], STATUS[a['status']],
                 len(d['impact'][key])], url(asset=key, batch=selected))
    elif view == 'risks':
        from .risk_trends import report
        heads = ['优先级','趋势','设备','客户端','资产','来源','规则','控制参考','当前负责人','期限','上次命中']
        for item in report(d['batch'])['items']:
            add([item[k] or '—' for k in ('priority','trend','device','client','asset','source','rule','control','owner','due','last_seen')],
                url(batch=item['last_seen'], asset=item['asset'], device=item['device']))
    elif view == 'models':
        from .model_endpoints import describe
        heads = ['配置端点', '分类', '设备', '客户端', '策略', '涉及设备数']
        for a in assets:
            key = a['key']
            if key.startswith('endpoint:') and (not status or a['status'] == status):
                add([*describe(key), a['device'], a['client'], STATUS[a['status']], len(d['impact'][key])],
                    url(asset=key, batch=selected))
    elif view == 'components':
        heads = ['组件与指纹前 12 位', '设备', '客户端', '企业策略', '静态检查（只用规则）', '规则编号']
        for a in assets:
            key = a['key']
            if key.split(':')[0] in CODE:
                name, version = key.rsplit('@', 1)
                add([name + '@' + version[:12], a['device'], a['client'], STATUS[a['status']],
                     a.get('scan','UNSCANNED'), ', '.join(a.get('rules', [])) or '—'], url(asset=key, batch=selected))
    elif view == 'devices':
        heads = ['设备', '数据覆盖', '观察数', '需复核观察']
        for device, state in devices.items():
            if not coverage or state == coverage:
                add([device, COVER[state], counts[device], risks[device]], url(device=device, batch=selected))
    elif view == 'changes':
        heads = ['设备', '客户端', '资产与版本', '相对上一批']
        for row in d.get('changes', []):
            add(row)
    elif view == 'tickets':
        heads = ['工单', '设备', '资产与版本', '负责人', '期限', '复核人', '最近复测', '结论']
        for t in d['tickets']:
            add([t['id'], t['device'], t['asset'], t['owner'], t['due'], t['reviewer'] or '—',
                 t['checked'] or '—', RESULT[t['result']]], url(batch=t['opened'], asset=t['asset']))
    else:
        heads = ['批次', '采集时间 UTC', '观察数', '待补查设备', '完整覆盖率', '摘要前 16 位']
        for h in d['history']:
            add([h['id'], h['observed'][:19], h['observations'], h['gaps'],
                 f"{1-h['gaps']/len(devices):.1%}", h['digest'][:16]], url(batch=h['id']))
    base = {'view': view, 'batch': selected, 'q': query, 'coverage': coverage, 'status': status}
    if view == 'assets':
        base.update(asset=params.get('asset'), device=params.get('device'))
    try:
        page = max(1, min(int(params.get('page', '1')), max(1, (len(rows)+49)//50)))
    except ValueError:
        page = 1
    return TEMPLATE.render(d=d, view=view, views=VIEWS, heads=heads, statuses=STATUS, cover=COVER,
                           url=url, base=base, selected=selected, total=len(rows), page=page,
                           rows=rows[(page-1)*50:page*50], risk=len(risks),
                           active=sum(t['closed'] is None for t in d['tickets']))


TEMPLATE = Environment(autoescape=True).from_string('''<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>ADSS 资产分析中心</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f4f6fa;color:#182d42;font:14px/1.6 system-ui,sans-serif}header{background:#112942;color:white}main,header div{width:min(1160px,94%);margin:auto;padding:18px 0}header a{float:right;color:#aff4df}a{color:#096c70;text-decoration:none}a:hover{text-decoration:underline}h1{font-size:25px;margin:8px 0}small,footer{color:#53687e}section,article{border:1px solid #dfe5ed;border-radius:12px;background:white;overflow:auto}aside{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:22px 0}article{padding:16px 20px}b{display:block;font-size:28px;font-variant-numeric:tabular-nums}nav,form,footer{display:flex;gap:12px;align-items:center;flex-wrap:wrap;padding:15px}nav{border-bottom:1px solid #e4e9ee}nav a{padding:6px 10px;color:#46566b}nav .on{background:#dbf4ed;color:#00554c;font-weight:650;border-radius:6px}input,button,select{font:inherit;padding:7px 10px;border:1px solid #ccd7e2;background:white;border-radius:6px}input{flex:1;min-width:140px}button{cursor:pointer;background:#086966;color:white}table{width:100%;border-collapse:collapse;text-align:left}td,th{padding:13px 16px;border-bottom:1px solid #edf0f5;white-space:nowrap}th{background:#f6f8fb;color:#516278;font-weight:500}td:first-child{font-family:monospace}tr:hover{background:#f7fbfb}.warn{color:#a54514;font-weight:600}.ok{color:#007159}p{padding:0 16px;overflow-wrap:anywhere}@media(max-width:670px){aside{grid-template-columns:1fr 1fr;gap:8px}article{padding:10px}nav{gap:2px}}
</style><header><div>{% if console %}<a href="/">返回控制台 ↗</a>{% endif %}ADSS　/　Agent Security　·　本地只读</div></header><main>
<h1>资产分析中心</h1><small>盘点 #{{d.batch}}　{{d.observed[:19]|replace('T',' ')}} UTC　{% if selected %}<a href="/fleet">回到最新批次</a>{% endif %}</small>
<aside><article>纳管设备<b>{{d.devices|length}}</b></article><article>完整覆盖率<b>{{'%.1f'|format(100-100*(d.unknown|length)/(d.devices|length))}}%</b></article><article>需复核的设备<b class="warn">{{risk}}</b></article><article><a href="/fleet?view=tickets">当前未结工单 ↗</a><b>{{active}}</b></article></aside>
<section><nav>{% for k,label in views.items() %}<a class="{{'on' if k==view}}" href="{{url(view=k,batch=selected)}}">{{label}}</a>{% endfor %}</nav>
<form action="/fleet" method="get">{% for k in ('view','batch','asset','device') %}{% if base.get(k) %}<input type="hidden" name="{{k}}" value="{{base[k]}}">{% endif %}{% endfor %}
<input type="search" name="q" aria-label="关键词" maxlength="120" placeholder="搜索当前表格…" value="{{base.q}}">
{% for name,title,choices in [('coverage','覆盖',cover),('status','策略',statuses)] %}{% if view=='assets' or (view=='models' and name=='status') or (view=='devices' and name=='coverage') %}<select name="{{name}}" aria-label="{{title}}"><option value="">全部{{title}}</option>{% for k,v in choices.items() %}<option value="{{k}}" {{'selected' if base[name]==k}}>{{v}}</option>{% endfor %}</select>{% endif %}{% endfor %}
<button>筛选</button><a href="{{url(view=view,batch=selected)}}">清除条件</a></form>
{% if base.asset or base.device %}<p>精确匹配：{{base.asset or base.device}}</p>{% endif %}
<p><small>{{ {'assets':'点击资产反查本批全部关联设备。禁止是策略状态，不代表已阻断。','risks':'按优先级排序。搜索设备、控制编号、趋势或负责人。点击优先级查看最近一次命中时的资产。本次消失不代表工单关闭。','models':'仅表示已配置，不代表实际调用。已知服务商域名不代表获批。点击端点查看关联设备。','components':'仅检查清单或配置，不代表运行安全。点击组件反查完整版本与关联设备。','devices':'点击设备查看资产。部分、不支持和未报均需补查。','changes':'仅比较设备、客户端和版本组合。本次未见不等于已卸载。','tickets':'显示当前全部工单，不随历史批次回溯。点击编号查看开单批次的关联资产。','history':'最近 20 批，点击批次查看当时的资产。'}[view] }}</small></p>
<table><thead><tr>{% for h in heads %}<th>{{h}}</th>{% endfor %}</tr></thead><tbody>{% for cells,link in rows %}<tr>{% for cell in cells %}<td class="{{'warn' if cell in ['P0','P1','REJECT','REVIEW','禁止','待核实','待补查','未报','仍存在'] else 'ok' if cell in ['复测通过','完整','已批准']}}">{% if loop.first and link %}<a href="{{link}}">{{cell}}</a>{% else %}{{cell}}{% endif %}</td>{% endfor %}</tr>{% else %}<tr><td colspan="{{heads|length}}">没有匹配记录。</td></tr>{% endfor %}</tbody></table>
<footer>共 {{total}} 条 · 第 {{page}} 页 {% if page>1 %}<a href="{{url(page=page-1,**base)}}">上一页</a>{% endif %}{% if total>page*50 %}<a href="{{url(page=page+1,**base)}}">下一页</a>{% endif %}</footer></section></main></html>''')
