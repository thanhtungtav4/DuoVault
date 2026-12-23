# -*- coding: utf-8 -*-
# Build dark-luxe mockup gallery + clickable prototype for the vault app.
import json, sys, re, os
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, '..', 'mockup')
defs = open(os.path.join(HERE, 'icons.svg'), encoding='utf-8').read()
EXTRA_ICONS = '''
<symbol id="link" viewBox="0 0 24 24"><path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/></symbol>
<symbol id="copy" viewBox="0 0 24 24"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h8"/></symbol>
<symbol id="share" viewBox="0 0 24 24"><path d="M12 3v12M7 8l5-5 5 5"/><path d="M5 13v6a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-6"/></symbol>
<symbol id="download" viewBox="0 0 24 24"><path d="M12 3v12M7 10l5 5 5-5M5 21h14"/></symbol>
<symbol id="door" viewBox="0 0 24 24"><path d="M14 3H6v18h8M10 12h11M18 9l3 3-3 3"/></symbol>
<symbol id="hand" viewBox="0 0 24 24"><path d="M8 13V5.5a1.5 1.5 0 0 1 3 0V12M11 11V4.5a1.5 1.5 0 0 1 3 0V12M14 11.5V6a1.5 1.5 0 0 1 3 0v8a7 7 0 0 1-7 7h-.5a6 6 0 0 1-4.6-2.2L3.4 16a1.6 1.6 0 0 1 2.4-2l2.2 2"/></symbol>
<symbol id="refresh" viewBox="0 0 24 24"><path d="M20 11a8 8 0 0 0-14.9-3M4 4v4h4M4 13a8 8 0 0 0 14.9 3M20 20v-4h-4"/></symbol>
<symbol id="sparkle" viewBox="0 0 24 24"><path d="M12 3v4M12 17v4M3 12h4M17 12h4M6 6l2.5 2.5M15.5 15.5 18 18M6 18l2.5-2.5M15.5 8.5 18 6"/></symbol>
'''
defs = defs.replace('</defs>', EXTRA_ICONS + '</defs>')
defs = '<svg width="0" height="0" style="position:absolute" aria-hidden="true">' + defs + '</svg>'

CSS = r'''
:root{
 --bg:#0B0C0E; --s1:#141619; --s2:#1B1E22; --s3:#24282D; --line:rgba(255,255,255,.08); --line2:rgba(255,255,255,.14);
 --tx:#F3F2EE; --tx2:rgba(243,242,238,.72); --tx3:rgba(243,242,238,.56);
 --jade:#6ADBBE; --jade-ink:#05261E; --jade-10:rgba(106,219,190,.10); --jade-20:rgba(106,219,190,.22);
 --gold:#E5B970; --gold-10:rgba(229,185,112,.12); --red:#FF7A6B; --red-10:rgba(255,122,107,.12);
}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",Roboto,Arial,sans-serif;background:#060708;color:var(--tx);-webkit-font-smoothing:antialiased}
.mono{font-family:ui-monospace,"SF Mono",Menlo,monospace;font-variant-numeric:tabular-nums}
.t-xl{font-size:30px;font-weight:650;letter-spacing:-.02em;line-height:1.12}
.t-lg{font-size:20px;font-weight:650;letter-spacing:-.01em;line-height:1.25}
.t-md{font-size:15px;line-height:1.45}
.t-sm{font-size:12px;line-height:1.45}
.b{font-weight:650}.mut{color:var(--tx2)}.dim{color:var(--tx3)}.jade{color:var(--jade)}.gold{color:var(--gold)}.red{color:var(--red)}
svg.ic{width:20px;height:20px;stroke:currentColor;fill:none;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round;flex:none}
svg.ic.s{width:16px;height:16px}svg.ic.l{width:28px;height:28px}svg.ic.xl{width:40px;height:40px;stroke-width:1.4}
.row{display:flex;align-items:center;gap:8px}.between{justify-content:space-between}.col{display:flex;flex-direction:column}.spacer{flex:1}.center{text-align:center;align-items:center}

.phone{width:360px;height:760px;border-radius:52px;padding:9px;background:#000;box-shadow:0 0 0 1px #2B2E33,0 0 0 2px #0d0e10,0 30px 60px rgba(0,0,0,.55);flex:none}
.screen{position:relative;width:100%;height:100%;border-radius:44px;overflow:hidden;background:var(--bg);display:flex;flex-direction:column}
.status{height:50px;flex:none;display:flex;align-items:center;justify-content:space-between;padding:0 30px;font-size:14px;font-weight:650;position:relative;z-index:3}
.island{position:absolute;left:50%;top:11px;transform:translateX(-50%);width:100px;height:29px;border-radius:16px;background:#000}
.batt{width:22px;height:11px;border-radius:3px;border:1.5px solid currentColor;position:relative;opacity:.9}.batt::after{content:"";position:absolute;inset:1.5px 5px 1.5px 1.5px;background:currentColor;border-radius:1px}
.body{flex:1;min-height:0;padding:8px 20px 0;display:flex;flex-direction:column;position:relative;z-index:2}
.home{height:26px;flex:none;display:flex;align-items:center;justify-content:center;position:relative;z-index:3}.home i{width:124px;height:4px;border-radius:2px;background:#fff;opacity:.9}
.hdr{display:flex;align-items:center;justify-content:space-between;height:40px;margin-top:2px}
.iconbtn{width:40px;height:40px;border-radius:14px;display:flex;align-items:center;justify-content:center;background:var(--s2);border:1px solid var(--line);color:var(--tx)}
.iconbtn.ghost{background:transparent;border-color:transparent;margin-left:-10px}
.step{font-size:12px;color:var(--tx3);font-weight:650;letter-spacing:.06em}
.kicker{font-size:12px;font-weight:650;letter-spacing:.12em;text-transform:uppercase;color:var(--jade)}

.btn{height:50px;border-radius:18px;display:flex;align-items:center;justify-content:center;gap:8px;font-size:15px;font-weight:650;border:none;width:100%;font-family:inherit;flex:none}
.btn.primary{background:var(--jade);color:var(--jade-ink)}
.btn.light{background:var(--tx);color:#0B0C0E}
.btn.alt{background:var(--s2);color:var(--tx);border:1px solid var(--line)}
.btn.plain{background:transparent;color:var(--tx2)}
.btn.danger{background:var(--red-10);color:var(--red);border:1px solid rgba(255,122,107,.25)}
.btns{display:flex;flex-direction:column;gap:8px;margin-bottom:6px}
.chip{display:inline-flex;align-items:center;gap:6px;height:28px;padding:0 10px;border-radius:999px;font-size:12px;font-weight:650;background:var(--jade-10);color:var(--jade);white-space:nowrap}
.chip.n{background:var(--s3);color:var(--tx2)}.chip.g{background:var(--gold-10);color:var(--gold)}.chip.r{background:var(--red-10);color:var(--red)}
.card{background:var(--s1);border:1px solid var(--line);border-radius:22px;padding:16px}
.list{background:var(--s1);border:1px solid var(--line);border-radius:20px}
.list>.li{display:flex;align-items:center;gap:12px;padding:13px 16px;min-height:52px}
.list>.li+.li{border-top:1px solid var(--line)}
.li .ic2{width:32px;height:32px;border-radius:10px;display:flex;align-items:center;justify-content:center;background:var(--s3);color:var(--tx2);flex:none}
.li .val{font-size:12px;color:var(--tx3);text-align:right}
.sec{font-size:12px;font-weight:650;color:var(--tx3);letter-spacing:.1em;text-transform:uppercase;margin:20px 4px 8px}
.note{display:flex;gap:10px;padding:12px 14px;border-radius:16px;background:var(--s1);border:1px solid var(--line);font-size:12px;line-height:1.5;color:var(--tx2)}
.note svg{color:var(--jade);margin-top:1px}.note.g{background:var(--gold-10);border-color:rgba(229,185,112,.22)}.note.g svg{color:var(--gold)}
.note.r{background:var(--red-10);border-color:rgba(255,122,107,.22)}.note.r svg{color:var(--red)}
.toggle{width:46px;height:28px;border-radius:14px;background:var(--jade);position:relative;flex:none}
.toggle::after{content:"";position:absolute;right:3px;top:3px;width:22px;height:22px;border-radius:50%;background:var(--jade-ink)}
.toggle.off{background:var(--s3)}.toggle.off::after{right:auto;left:3px;background:var(--tx3)}
.radio{width:22px;height:22px;border-radius:50%;border:1.5px solid var(--line2);flex:none}
.on>.radio,.radio.on{border:7px solid var(--jade)}
.field{height:56px;border-radius:16px;background:var(--s1);border:1px solid var(--line2);display:flex;align-items:center;gap:10px;padding:0 16px;font-size:15px}
.field.focus{border-color:var(--jade);box-shadow:0 0 0 3px var(--jade-10)}
.caret{width:2px;height:20px;background:var(--jade);margin-left:-8px}
.avatar{width:32px;height:32px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:12px;font-weight:650;color:#0B0C0E;flex:none}
.av-m{background:#B9A9E8}.av-h{background:#F0B48F}.av-t{background:var(--tx)}
.stack{display:flex}.stack .avatar{box-shadow:0 0 0 2px var(--s1)}.stack .avatar+.avatar{margin-left:-8px}

.tiles{display:grid;grid-template-columns:repeat(3,1fr);gap:3px;border-radius:18px;overflow:hidden}
.tile{aspect-ratio:1;position:relative}
.tile .dur{position:absolute;right:5px;bottom:5px;font-size:12px;font-weight:650;color:#fff;background:rgba(0,0,0,.62);padding:1px 6px;border-radius:7px}
.tile .who{position:absolute;left:6px;bottom:6px;width:18px;height:18px;font-size:12px}
.tile .sel{position:absolute;right:6px;top:6px;width:22px;height:22px;border-radius:50%;border:1.5px solid rgba(255,255,255,.85);background:rgba(0,0,0,.15)}
.tile.picked::after{content:"";position:absolute;inset:0;box-shadow:inset 0 0 0 3px var(--jade)}
.tile.picked .sel{background:var(--jade);border-color:var(--jade);display:flex;align-items:center;justify-content:center;color:var(--jade-ink)}
.g1{background:linear-gradient(155deg,#C98B63,#4A2A1D)}.g2{background:linear-gradient(155deg,#86ADA6,#1F3633)}.g3{background:linear-gradient(155deg,#A99BC9,#2E2745)}
.g4{background:linear-gradient(155deg,#D9B46A,#4D3818)}.g5{background:linear-gradient(155deg,#7EA4CF,#1C2F47)}.g6{background:linear-gradient(155deg,#C98A80,#41221E)}
.g7{background:linear-gradient(155deg,#93B07E,#26361D)}.g8{background:linear-gradient(155deg,#B8A08A,#3C3026)}.g9{background:linear-gradient(155deg,#8C95A6,#1F232B)}
.seg{display:flex;gap:6px;padding:4px;border-radius:14px;background:var(--s1);border:1px solid var(--line);margin:14px 0}
.seg span{flex:1;text-align:center;padding:7px 0;border-radius:10px;font-size:12px;font-weight:650;color:var(--tx3)}
.seg span.on{background:var(--s3);color:var(--tx)}
.dock{position:absolute;left:20px;right:20px;bottom:34px;height:64px;border-radius:24px;background:rgba(27,30,34,.86);backdrop-filter:blur(20px);-webkit-backdrop-filter:blur(20px);border:1px solid var(--line2);display:flex;align-items:center;justify-content:space-around;z-index:4}
.dock .tab{display:flex;flex-direction:column;align-items:center;gap:3px;font-size:12px;font-weight:650;color:var(--tx3);padding:6px 14px;border-radius:16px}
.dock .tab.on{color:var(--tx);background:var(--s3)}
.fab{position:absolute;right:20px;bottom:112px;height:52px;padding:0 20px;border-radius:18px;background:var(--jade);color:var(--jade-ink);display:flex;align-items:center;gap:8px;font-weight:650;font-size:15px;z-index:4}
.fade-b{position:absolute;left:0;right:0;bottom:0;height:150px;background:linear-gradient(0deg,var(--bg) 35%,transparent);z-index:3;pointer-events:none}

.dial{position:relative;width:184px;height:184px;margin:0 auto;display:flex;align-items:center;justify-content:center}
.dial i{position:absolute;border-radius:50%;border:1px solid var(--line2)}
.dial i:nth-child(1){inset:0;border-style:dashed;border-color:rgba(255,255,255,.12)}
.dial i:nth-child(2){inset:22px}.dial i:nth-child(3){inset:44px;border-color:var(--jade-20)}
.dial .core{width:72px;height:72px;border-radius:24px;background:var(--s2);border:1px solid var(--line2);display:flex;align-items:center;justify-content:center;color:var(--jade);position:relative}
.ticks{position:absolute;inset:8px;border-radius:50%;background:repeating-conic-gradient(from 0deg,rgba(255,255,255,.18) 0 .6deg,transparent .6deg 7.5deg);-webkit-mask:radial-gradient(circle,transparent 79px,#000 80px,#000 84px,transparent 85px);mask:radial-gradient(circle,transparent 79px,#000 80px,#000 84px,transparent 85px)}

.otp{display:grid;grid-template-columns:repeat(6,1fr);gap:8px}
.otp span{height:58px;border-radius:14px;background:var(--s1);border:1px solid var(--line2);display:flex;align-items:center;justify-content:center;font-size:22px;font-weight:650}
.otp span.cur{border-color:var(--jade);box-shadow:0 0 0 3px var(--jade-10)}
.code{display:grid;grid-template-columns:repeat(4,1fr);gap:8px}
.code span{background:var(--s1);border:1px solid var(--line);border-radius:14px;padding:13px 0;text-align:center;font-size:20px;font-weight:650;letter-spacing:.04em}
.words{display:grid;grid-template-columns:repeat(2,1fr);gap:8px}
.words span{background:var(--s1);border:1px solid var(--line);border-radius:14px;padding:11px 12px;font-size:15px}
.words em{font-style:normal;color:var(--tx3);font-size:12px;margin-right:10px}
.meter{display:grid;grid-template-columns:repeat(4,1fr);gap:4px}.meter i{height:4px;border-radius:2px;background:var(--s3)}.meter i.on{background:var(--jade)}
.bar{height:6px;border-radius:3px;background:var(--s3);overflow:hidden;position:relative}.bar i{position:absolute;left:0;top:0;bottom:0;background:var(--jade);border-radius:3px}.bar u{position:absolute;top:0;bottom:0;background:var(--gold);text-decoration:none}
.qr{width:176px;height:176px;border-radius:24px;background:#F3F2EE;padding:14px;margin:0 auto;position:relative}
.qr .m{width:100%;height:100%;background:conic-gradient(from 90deg at 2px 2px,#0B0C0E 90deg,#0000 0) 0 0/12px 12px;-webkit-mask:radial-gradient(circle,#000 58%,#0000 60%) 0 0/6px 6px;mask:radial-gradient(circle,#000 58%,#0000 60%) 0 0/6px 6px}
.qr .eye{position:absolute;width:40px;height:40px;border:6px solid #0B0C0E;border-radius:10px;background:#F3F2EE}.qr .eye::after{content:"";position:absolute;inset:5px;background:#0B0C0E;border-radius:3px}
.qr .logo{position:absolute;left:50%;top:50%;width:40px;height:40px;transform:translate(-50%,-50%);border-radius:12px;background:#0B0C0E;color:var(--jade);display:flex;align-items:center;justify-content:center}

.media{position:absolute;inset:0;z-index:1}
.scene{position:absolute;inset:0;background:radial-gradient(60% 40% at 30% 35%,rgba(242,201,160,.55),transparent 70%),radial-gradient(50% 35% at 70% 65%,rgba(92,134,181,.5),transparent 70%),linear-gradient(180deg,#24313A,#0E1316)}
.scene.photo{background:radial-gradient(70% 45% at 40% 40%,rgba(232,170,120,.75),transparent 70%),radial-gradient(60% 40% at 75% 70%,rgba(120,90,160,.55),transparent 70%),linear-gradient(180deg,#3A2A25,#120D0C)}
.blurred{filter:blur(22px) saturate(.7);transform:scale(1.15)}
.scrim-t{position:absolute;left:0;right:0;top:0;height:140px;background:linear-gradient(180deg,rgba(0,0,0,.6),transparent);z-index:2}
.scrim-b{position:absolute;left:0;right:0;bottom:0;height:260px;background:linear-gradient(0deg,rgba(0,0,0,.75),transparent);z-index:2}
.wm{position:absolute;font-size:12px;font-weight:650;color:rgba(255,255,255,.26);transform:rotate(-18deg);white-space:nowrap;letter-spacing:.06em;z-index:2}
.track{height:4px;border-radius:2px;background:rgba(255,255,255,.22);position:relative;margin:10px 0 8px}
.track i{position:absolute;left:0;top:0;bottom:0;width:38%;background:#fff;border-radius:2px}.track u{position:absolute;left:38%;top:0;bottom:0;width:22%;background:rgba(255,255,255,.4)}
.track b{position:absolute;left:38%;top:50%;width:14px;height:14px;border-radius:50%;background:#fff;transform:translate(-50%,-50%)}
.pbtn{width:60px;height:60px;border-radius:50%;background:#fff;color:#000;display:flex;align-items:center;justify-content:center}
.sheet{position:absolute;left:8px;right:8px;bottom:8px;z-index:5;background:var(--s1);border:1px solid var(--line2);border-radius:36px;padding:10px 20px 8px}
.grab{width:40px;height:5px;border-radius:3px;background:var(--line2);margin:0 auto 18px}
.dim-bg{position:absolute;inset:0;background:rgba(0,0,0,.55);z-index:4}
.badge{width:56px;height:56px;border-radius:18px;display:flex;align-items:center;justify-content:center;background:var(--s2);border:1px solid var(--line2);color:var(--jade);flex:none}
.badge.g{color:var(--gold);background:var(--gold-10);border-color:rgba(229,185,112,.25)}.badge.r{color:var(--red);background:var(--red-10);border-color:rgba(255,122,107,.25)}
.opt{display:flex;gap:12px;align-items:flex-start;padding:16px;border-radius:20px;background:var(--s1);border:1px solid var(--line)}
.opt.on{border-color:var(--jade);background:linear-gradient(0deg,var(--jade-10),var(--jade-10)),var(--s1)}
.opt .oi{width:40px;height:40px;border-radius:13px;background:var(--s3);display:flex;align-items:center;justify-content:center;color:var(--tx2);flex:none}
.opt.on .oi{background:var(--jade);color:var(--jade-ink)}
.opt .radio{margin-left:auto;margin-top:9px}
.pills{display:flex;flex-wrap:wrap;gap:8px}.pills span{height:36px;padding:0 14px;border-radius:12px;display:flex;align-items:center;font-size:12px;font-weight:650;background:var(--s1);border:1px solid var(--line);color:var(--tx2)}
.pills span.on{background:var(--tx);color:#0B0C0E;border-color:var(--tx)}
.tl{position:relative;padding-left:24px}.tl::before{content:"";position:absolute;left:6px;top:10px;bottom:10px;width:1px;background:var(--line2)}
.ev{position:relative;padding:8px 0}.ev::before{content:"";position:absolute;left:-23px;top:13px;width:10px;height:10px;border-radius:50%;background:var(--bg);border:1.5px solid var(--tx3)}
.ev.ok::before{border-color:var(--jade)}.ev.bad::before{border-color:var(--red);background:var(--red)}
.prog-ring{width:132px;height:132px;border-radius:50%;margin:0 auto;background:conic-gradient(var(--jade) 0 66%,var(--s3) 66% 100%);display:flex;align-items:center;justify-content:center}
.prog-ring>div{width:116px;height:116px;border-radius:50%;background:var(--bg);display:flex;flex-direction:column;align-items:center;justify-content:center}
.countdown{font-size:44px;font-weight:650;letter-spacing:-.02em}
.logo{width:36px;height:36px;border-radius:11px;display:flex;align-items:center;justify-content:center;font-size:12px;font-weight:650;color:#fff;flex:none}
.check{width:20px;height:20px;border-radius:50%;background:var(--jade);color:var(--jade-ink);display:flex;align-items:center;justify-content:center;flex:none}
.check svg{width:12px;height:12px;stroke-width:3}
.check.off{background:var(--s3);color:var(--tx3)}
/* Hotspot là button thật: reset specificity 0 để class cũ thắng; viền focus ngọc thắng hints dashed. */
:where(.phone button){font:inherit;color:inherit;background:none;border:0;padding:0;text-align:inherit;appearance:none}
button.li,button.card,button.opt{width:100%}
:focus-visible{outline:3px solid var(--jade);outline-offset:2px}
.phone [data-go]:focus-visible{outline:3px solid var(--jade);outline-offset:2px;animation:none}
.phone button.media:focus-visible{outline-offset:-3px;box-shadow:inset 0 0 0 3px var(--jade)}
'''

def ic(name, cls='', extra=''):
    # Icon trang trí: tên accessible nằm ở chữ hiển thị hoặc aria-label của nút chứa nó.
    return f'<svg class="ic {cls}" aria-hidden="true" focusable="false"{extra}><use href="#{name}"/></svg>'
def G(go): return f' data-go="{go}"' if go else ''
# Focus mặc định khi vào màn bằng bàn phím: màn mà hotspot đầu tiên là hành
# động phá hoại/cấp quyền/xác thực (xóa bản gốc, cho xem, gia hạn, Face ID,
# giả lập chụp) phải đánh dấu tường minh điểm focus an toàn bằng
# data-focus-first — nút an toàn (Giữ lại/Từ chối/Quay lại/mật khẩu), hoặc
# tiêu đề tabindex="-1" khi không có nút an toàn (màn 30: Gia hạn/Xóa space)
# để Enter auto-repeat/quán tính không kích hoạt hành động đó. Không đổi
# thứ tự DOM, không tabindex dương. focusFirst ưu tiên dấu này, fallback
# hotspot đầu tiên (các màn còn lại nút đầu đã là Quay lại/Đóng/điều hướng).
def FF(focus_first): return ' data-focus-first' if focus_first else ''
def status(): return '<div class="status"><span class="mono">9:41</span><span class="island"></span><span class="batt"></span></div>'
def home(): return '<div class="home"><i></i></div>'
def ibtn(icon, go, label, cls='', style='', focus_first=False):
    # Nút chỉ có icon: label (hành động + đích) bắt buộc, không để tên accessible rỗng.
    if not label or not label.strip(): raise ValueError('ibtn cần label')
    return f'<button type="button" class="iconbtn {cls}"{G(go)}{FF(focus_first)} aria-label="{label}" style="{style}">{ic(icon)}</button>'
def hdr(back=None, right='', icon='back', mid=''):
    labels = {'back': 'Quay lại', 'x': 'Đóng'}
    l = ibtn(icon, back, labels[icon], cls='ghost') if back is not None else '<span></span>'
    return f'<div class="hdr">{l}{mid}{right or "<span></span>"}</div>'
def btn(label, kind='primary', go=None, icon=None, style='', focus_first=False):
    i = ic(icon) if icon else ''
    return f'<button type="button" class="btn {kind}"{G(go)}{FF(focus_first)} style="{style}">{i}{label}</button>'
def chip(t, k='', icon=None, go=None, style=''):
    inner = f'{ic(icon,"s") if icon else ""}{t}'
    if go: return f'<button type="button" class="chip {k}"{G(go)} style="{style}">{inner}</button>'
    return f'<span class="chip {k}" style="{style}">{inner}</span>'
def note(t, k='', icon='info', style=''):
    return f'<div class="note {k}" style="{style}">{ic(icon,"s")}<span>{t}</span></div>'
def li(label, val='', icon=None, go=None, right=None, sub=None, style='', lead=''):
    i = lead or (f'<span class="ic2">{ic(icon,"s")}</span>' if icon else '')
    lab = f'<div style="flex:1;min-width:0"><div class="t-md">{label}</div>' + (f'<div class="t-sm dim">{sub}</div>' if sub else '') + '</div>'
    r = right if right is not None else (f'<span class="val">{val}</span>' if val else '')
    o, c = ('<button type="button"', '</button>') if go else ('<div', '</div>')
    return f'{o} class="li"{G(go)} style="{style}">{i}{lab}{r}{c}'
def lst(*rows, style=''): return f'<div class="list" style="{style}">{"".join(rows)}</div>'
def _dock(tabs, active):
    # Tab đang active là trang trí (không focusable); tab còn lại là button thật.
    out = []
    for n, i, g in tabs:
        if n == active: out.append(f'<div class="tab on">{ic(i)}{n}</div>')
        else: out.append(f'<button type="button" class="tab"{G(g)}>{ic(i)}{n}</button>')
    return '<div class="fade-b"></div><div class="dock">' + ''.join(out) + '</div>'
def dock(active):
    return _dock([('Két','grid',9),('Space','users',14),('Cài đặt','gear',37)], active)
def dock_aux(active='Thiết bị'):
    # Dock thiết bị phụ (màn 52): không tab Két, không tab quản trị/cài đặt máy chính.
    return _dock([('Space','users',14),('Thông báo','bell',51),('Thiết bị','phone',52)], active)
def tiles(seq, go=None, dur=None, who=None, picked=(), sel=False, style=''):
    dur = dur or {}; who = who or {}
    out=[]
    for k,c in enumerate(seq):
        inner=''
        if k in dur: inner+=f'<span class="dur mono">{dur[k]}</span>'
        if k in who: inner+=f'<span class="avatar who {who[k]}"></span>'
        if sel: inner+=f'<span class="sel">{ic("check","s") if k in picked else ""}</span>'
        if go:
            kind = 'video' if k in dur else 'ảnh'
            label = f'Mở {kind} {k+1}' + (f', dài {dur[k]}' if k in dur else '')
            out.append(f'<button type="button" class="tile g{c} {"picked" if k in picked else ""}"{G(go)} aria-label="{label}">{inner}</button>')
        else:
            out.append(f'<div class="tile g{c} {"picked" if k in picked else ""}">{inner}</div>')
    return f'<div class="tiles" style="{style}">{"".join(out)}</div>'
def dial(icon='lock', style=''):
    return f'<div class="dial" style="{style}"><i></i><i></i><i></i><span class="ticks"></span><div class="core">{ic(icon,"xl")}</div></div>'
def qr():
    return '<div class="qr"><div class="m"></div><span class="eye" style="left:14px;top:14px"></span><span class="eye" style="right:14px;top:14px"></span><span class="eye" style="left:14px;bottom:14px"></span><span class="logo">'+ic('lock')+'</span></div>'
def phone(body, cls='', bg=''):
    return f'<div class="screen {cls}">{bg}{status()}{body}{home()}</div>'
def B(*parts, style=''): return f'<div class="body" style="{style}">{"".join(parts)}</div>'

S = []  # (num, section, title, desc, html)
def add(sec, title, desc, html): S.append((len(S)+1, sec, title, desc, html))

# ---------------- Bắt đầu ----------------
add('Bắt đầu','Chào mừng','Lời hứa ngắn gọn, có giới hạn ở các màn sau (spec §4.1). Hai lối vào: tạo mới hoặc mở két trên máy mới.', phone(B(
 '<div style="height:40px"></div>', dial('lock'),
 '<div class="t-xl" style="margin-top:36px">Ảnh của bạn.<br>Khóa nằm trên máy bạn.</div>',
 '<div class="col" style="gap:12px;margin-top:24px">',
 '<div class="row t-md mut">'+ic('lock','s')+'Mã hóa ngay trên máy, trước khi lên cloud</div>',
 '<div class="row t-md mut">'+ic('users','s')+'Chia sẻ cho một người, có thời hạn</div>',
 '<div class="row t-md mut">'+ic('shield','s')+'Máy chủ không giữ khóa giải mã két của bạn</div></div>',
 '<div class="spacer"></div><div class="btns">', btn('Bắt đầu','primary',2), btn('Tôi đã có két — mở trên máy này','plain',35), '</div>')))

add('Bắt đầu','Nhập email','Email chỉ để đăng nhập và nhận thông báo (FR-01).', phone(B(
 hdr(1, '<span class="step">1 / 6</span>'),
 '<div class="t-xl" style="margin-top:20px">Email của bạn</div>',
 '<div class="t-md mut" style="margin-top:8px">Dùng để đăng nhập và nhận thông báo bảo mật. Không dùng để mở két.</div>',
 '<div class="field focus" style="margin-top:28px">'+ic('mail','s')+'<span>ban@example.com</span><span class="caret" style="margin-left:0"></span></div>',
 '<div class="spacer"></div><div class="btns">', btn('Gửi mã xác nhận','primary',3), '</div>')))

add('Bắt đầu','Mã OTP','Mã 6 số, hết hạn sau 10 phút; có thể đăng ký passkey.', phone(B(
 hdr(2, '<span class="step">2 / 6</span>'),
 '<div class="t-xl" style="margin-top:20px">Nhập mã<br>trong email</div>',
 '<div class="t-md mut" style="margin-top:8px">Đã gửi tới <span class="b" style="color:var(--tx)">b•••@example.com</span></div>',
 f'<button type="button" class="otp mono" style="margin-top:28px"{G(4)} aria-label="Nhập mã OTP, tiếp tục tới màn Mật khẩu két"><span>4</span><span>8</span><span>2</span><span>0</span><span class="cur"></span><span></span></button>',
 '<div class="t-sm dim" style="margin-top:14px">Gửi lại mã sau <span class="mono">60</span> giây</div>',
 '<div class="spacer"></div><div class="btns">', btn('Xác nhận','primary',4), btn('Đăng ký passkey cho tài khoản','plain',4,'key'), '</div>')))

add('Bắt đầu','Mật khẩu két','Mật khẩu mở két, tách khỏi tài khoản; báo khi yếu (FR-01, Argon2id ở §4.3a).', phone(B(
 hdr(3, '<span class="step">3 / 6</span>'),
 '<div class="t-xl" style="margin-top:20px">Đặt mật khẩu két</div>',
 '<div class="t-md mut" style="margin-top:8px">Không ai lấy lại được mật khẩu này cho bạn — kể cả chúng tôi.</div>',
 '<div class="field focus" style="margin-top:24px">'+ic('lock','s')+'<span class="mono" style="letter-spacing:.2em">••••••••••••••</span><span class="caret" style="margin-left:0"></span><span class="spacer"></span>'+ic('eyeoff','s')+'</div>',
 '<div class="meter" style="margin-top:12px"><i class="on"></i><i class="on"></i><i class="on"></i><i></i></div>',
 '<div class="row between t-sm" style="margin-top:8px"><span class="jade b">Mạnh</span><span class="dim">14 ký tự</span></div>',
 '<div class="col" style="gap:10px;margin-top:20px">',
 f'<div class="row t-sm mut"><span class="check">{ic("check")}</span>Ít nhất 12 ký tự</div>',
 f'<div class="row t-sm mut"><span class="check">{ic("check")}</span>Không nằm trong danh sách mật khẩu phổ biến</div>',
 f'<div class="row t-sm mut"><span class="check off">{ic("check")}</span>Gợi ý: dùng cụm 4–5 từ dễ nhớ</div></div>',
 '<div class="spacer"></div><div class="btns">', btn('Tiếp tục','primary',5), '</div>')))

add('Bắt đầu','Khóa khôi phục','Một trong ba cách mở khóa chủ két (§4.3a).', phone(B(
 hdr(4, '<span class="step">4 / 6</span>'),
 '<div class="row" style="margin-top:16px;gap:14px"><span class="badge g">'+ic('key','l')+'</span><div class="t-lg">Khóa khôi phục<br>của bạn</div></div>',
 '<div class="t-md mut" style="margin-top:14px">Cách duy nhất mở két khi mất máy và quên mật khẩu. Chúng tôi không giữ bản nào.</div>',
 '<div class="words mono" style="margin-top:18px">'+''.join(f'<span><em>{i+1}</em>{w}</span>' for i,w in enumerate(['MK7Q','2HXD','9PLA','W4TC','RN8E','JV3B','Q6SF','Z1UY']))+'</div>',
 note('Ghi ra giấy hoặc lưu vào trình quản lý mật khẩu. Đừng chụp màn hình — ảnh có thể tự đồng bộ lên cloud.','g','alert','margin-top:14px'),
 '<div class="spacer"></div><div class="btns">', btn('Tôi đã lưu','primary',6), btn('Lưu vào trình quản lý mật khẩu','plain',6), '</div>')))

add('Bắt đầu','Bật Face ID','Khóa phần cứng trên máy bọc khóa két; mất hiệu lực khi thêm khuôn mặt mới (§4.3a).', phone(B(
 hdr(5, '<span class="step">5 / 6</span>'),
 '<div style="height:36px"></div>', dial('face'),
 '<div class="t-xl center" style="margin-top:32px;text-align:center">Mở két bằng<br>Face ID</div>',
 '<div class="t-md mut" style="margin-top:10px;text-align:center">Khóa két được bọc bằng API bảo mật của hệ điều hành trên máy này. Nếu ai đó thêm khuôn mặt mới vào máy, Face ID sẽ ngừng mở két cho đến khi bạn nhập mật khẩu.</div>',
 '<div class="spacer"></div><div class="btns">', btn('Bật Face ID','primary',7,'face'), btn('Để sau','plain',7), '</div>')))

add('Bắt đầu','Bật sao lưu','Sao lưu đã mã hóa đi thẳng từ máy lên cloud; cho bỏ qua (FR-13).', phone(B(
 hdr(6, '<span class="step">6 / 6</span>'),
 '<div class="t-xl" style="margin-top:20px">Sao lưu két</div>',
 '<div class="t-md mut" style="margin-top:8px">Bản sao lưu được mã hóa trên máy rồi mới tải lên. Cloud chỉ thấy tệp không đọc được.</div>',
 '<div class="list" style="margin-top:22px">',
 f'<div class="li" style="background:var(--jade-10);border-radius:20px 20px 0 0"><span class="logo" style="background:#2F6BC0">GD</span><div style="flex:1"><div class="t-md b">Google Drive</div><div class="t-sm dim">Chỉ thư mục của app</div></div><span class="radio on"></span></div>',
 '<div class="li"><span class="logo" style="background:#2A6FB0">OD</span><div style="flex:1"><div class="t-md b">OneDrive</div><div class="t-sm dim">Thư mục ứng dụng</div></div><span class="radio"></span></div>',
 '<div class="li"><span class="logo" style="background:#5B6472">iC</span><div style="flex:1"><div class="t-md b">iCloud</div><div class="t-sm dim">Chỉ cho sao lưu két</div></div><span class="radio"></span></div></div>',
 note('Mục tiêu giữ ít nhất 2 bản sao lưu hoàn chỉnh trên cloud đã chọn. Mở bản sao lưu cần mật khẩu két hoặc khóa khôi phục.','', 'shield','margin-top:14px'),
 '<div class="spacer"></div><div class="btns">', btn('Bật sao lưu với Google Drive','primary',9), btn('Bỏ qua lúc này','plain',9), '</div>')))

# ---------------- Két ----------------
add('Két','Mở két','Mỗi lần mở két cần sinh trắc học hoặc mật khẩu (FR-08).', phone(B(
 '<div style="height:84px"></div>', dial('lock'),
 '<div class="t-xl" style="margin-top:36px;text-align:center">Két đang khóa</div>',
 '<div class="t-md mut" style="margin-top:8px;text-align:center">Nội dung chỉ được giải mã trên máy này.</div>',
 '<div class="spacer"></div><div class="btns">', btn('Mở bằng Face ID','primary',9,'face'), btn('Dùng mật khẩu két','plain',9,focus_first=True), '</div>',
 f'<div class="row t-sm dim" style="justify-content:center;margin-bottom:6px">{ic("shield","s")}Máy chính của két</div>')))

add('Két','Két','Lưới ảnh/video, trạng thái sao lưu ở đầu, nút Nhập trong vùng ngón cái.', phone(B(
 hdr(None, ibtn('lock', 8, 'Khóa két, tới màn Mở két'), mid=''),
 '<div class="t-xl" style="margin-top:4px">Két</div>',
 '<div class="row t-sm mut" style="margin-top:6px"><span class="mono">1.284</span> ảnh · <span class="mono">96</span> video · <span class="mono">38,2</span> GB</div>',
 '<div class="row" style="margin-top:12px;gap:6px">'+chip('Đã sao lưu · 2 giờ trước','', 'cloud')+chip('Demo: két trống','n',go=39)+'</div>',
 '<div class="seg"><span class="on">Tất cả</span><span>Ảnh</span><span>Video</span><span>Album</span></div>',
 '<div class="t-sm b dim" style="margin-bottom:8px;letter-spacing:.06em">THÁNG 12, 2026</div>',
 tiles([1,2,3,4,5,6,7,8,9,3,1,5,2,6,4],13,{1:'2:14',5:'0:48',8:'12:05'})),
 cls='', bg='') .replace(home(), f'<button type="button" class="fab"{G(10)}>{ic("plus")}Nhập</button>'+dock('Két')+home()))

add('Két','Chọn để nhập','Chọn từ thư viện ảnh của máy (FR-03).', phone(B(
 hdr(9, '<span class="t-sm b jade">Chọn tất cả</span>', 'x', '<span class="t-md b">Thư viện ảnh</span>'),
 '<div class="t-sm dim" style="margin:10px 0 10px">Hôm nay</div>',
 tiles([4,1,6,2,7,3,9,5,8,1,6,2,3,7,4,5,9,8],None,{2:'0:31',7:'3:02'},picked=(0,1,3,4,7,8),sel=True),
 ),'',''
 ).replace(home(), f'<div class="sheet" style="left:0;right:0;bottom:0;border-radius:28px 28px 44px 44px;padding:16px 20px 10px"><div class="row between" style="margin-bottom:12px"><span class="t-md b">6 mục đã chọn</span><span class="t-sm dim mono">1,2 GB</span></div>{btn("Mã hóa và nhập vào két","primary",11,"lock")}<div class="home" style="margin-top:6px"><i></i></div></div>'))

add('Két','Đang mã hóa','Mã hóa trên máy rồi mới ghi vào két; không có bản rõ tạm (§4.3a).', phone(B(
 hdr(9, '', 'x'),
 '<div style="height:24px"></div>',
 '<div class="prog-ring"><div><div class="t-xl mono">4/6</div><div class="t-sm dim">đã mã hóa</div></div></div>',
 '<div class="t-lg" style="margin-top:28px;text-align:center">Đang mã hóa và nhập</div>',
 '<div class="t-md mut" style="margin-top:6px;text-align:center">Giữ app mở. Ảnh được mã hóa ngay trên máy.</div>',
 lst(li('IMG_2041.HEIC','', None, None, f'<span class="check">{ic("check")}</span>'),
     li('IMG_2042.MOV','', None, None, f'<span class="check">{ic("check")}</span>', sub='3:02 · 412 MB'),
     li('IMG_2045.HEIC','', None, None, '<span class="t-sm jade b mono">68%</span>'),
     li('IMG_2047.HEIC','', None, None, '<span class="t-sm dim">Đang chờ</span>'), style='margin-top:24px'),
 '<div class="spacer"></div><div class="btns">', btn('Xong (giả lập)','alt',12), '</div>')))

add('Két','Xóa bản gốc?','Hỏi sau khi nhập; hệ điều hành sẽ xác nhận thêm (FR-03).', phone(
 B('<div class="t-xl" style="margin-top:44px">Két</div>', tiles([4,1,6,2,7,3,9,5,8],None,style='margin-top:16px')),
 bg='').replace(home(), f'<div class="dim-bg"></div><div class="sheet"><div class="grab"></div><span class="badge">{ic("check","l")}</span><div class="t-lg" style="margin-top:16px">Đã nhập 6 mục vào két</div><div class="t-md mut" style="margin-top:8px">Xóa 6 bản gốc khỏi thư viện ảnh của máy? Bản trong két đã được mã hóa và không bị ảnh hưởng.</div>{note("Chỉ xóa khi két đã sao lưu xong; chưa sao lưu mà mất máy thì mất hẳn. Hệ điều hành sẽ hỏi bạn xác nhận lần nữa. Ảnh đã xóa vào mục “Đã xóa gần đây” của máy.","", "info","margin-top:14px")}<div class="btns" style="margin-top:16px">{btn("Xóa bản gốc","light",9)}{btn("Giữ lại","plain",9,focus_first=True)}</div><div class="home"><i></i></div></div>'))

add('Két','Xem trong két','Trong két được xuất và chia sẻ vào space; khác với khi xem trong space.', phone(
 '<div class="body" style="padding:0"></div>', cls='', bg='<div class="media"><div class="scene photo"></div></div><div class="scrim-t"></div><div class="scrim-b"></div>'
 ).replace(status(), status()+f'<div style="position:absolute;top:56px;left:20px;right:20px;z-index:3" class="row between">{ibtn('back', 9, 'Quay lại màn Két')}<div style="text-align:center"><div class="t-md b">18 tháng 11</div><div class="t-sm mut">Đà Lạt · 21:04</div></div><div class="iconbtn">{ic("more")}</div></div>').replace(home(), f'<div style="position:absolute;left:20px;right:20px;bottom:40px;z-index:3"><div class="row" style="justify-content:space-around">' + f'<button type="button" class="col center" style="gap:6px"{G(21)}><span class="iconbtn" style="width:52px;height:52px;border-radius:18px">{ic("users")}</span><span class="t-sm mut">Vào space</span></button>' + ''.join(f'<div class="col center" style="gap:6px"><div class="iconbtn" style="width:52px;height:52px;border-radius:18px">{ic(i)}</div><span class="t-sm mut">{t}</span></div>' for t,i in [('Xuất','share'),('Thông tin','info'),('Xóa','trash')]) + '</div></div>'+home()))

# ---------------- Space ----------------
def scard(name, meta, chips, go, av='', blur=2, g=1):
    o, c = ('<button type="button"', '</button>') if go else ('<div', '</div>')
    return f'{o} class="card" style="margin-top:10px;padding:14px"{G(go)}><div class="row" style="gap:12px"><div class="tile g{g}" style="width:56px;height:56px;border-radius:16px;flex:none;filter:blur({blur}px)"></div><div style="flex:1;min-width:0"><div class="t-md b">{name}</div><div class="t-sm dim">{meta}</div></div>{av}</div><div class="row" style="margin-top:12px;gap:6px">{chips}</div>{c}'
add('Space','Danh sách space','Mỗi thẻ nói ngay chế độ và trạng thái. Thẻ dẫn tới các tình huống khác nhau.', phone(B(
 hdr(None, ibtn('plus', 15, 'Tạo space mới, tới màn Chọn cloud', style='background:var(--jade);color:var(--jade-ink);border:none')),
 '<div class="t-xl">Space</div>',
 '<div class="row" style="margin-top:8px;gap:6px">'+chip('Demo: space trống','n',go=40)+chip('Gói và quota','n',go=44)+'</div>',
 '<div class="t-sm dim" style="margin-top:6px">Gói miễn phí · sở hữu <span class="mono">1/1</span> · tham gia <span class="mono">3/3</span></div>',
 '<div style="height:10px"></div>',
 scard('Đà Lạt tháng 11','Bạn là chủ · 142 mục · 1,8 GiB', chip('Còn 5 ngày','', 'hourglass'), 20, '<div class="stack"><span class="avatar av-t">T</span><span class="avatar av-m">M</span></div>',2,1),
 scard('Hai đứa mình','Hân là chủ · 37 mục', chip('Cùng online','', 'wifi')+chip('Hân offline','n'), 27, '<span class="avatar av-h">H</span>',2,5),
 scard('Kỷ niệm 1 năm','An là chủ · 64 mục', chip('Đã hết hạn','g','clock'), 29, '<span class="avatar" style="background:#9FD3C4">A</span>',6,4),
 scard('Đà Lạt tháng 11','Tùng là chủ', chip('Đã thu hồi với bạn','r','lock'), 42, '',8,9),
 ).replace('</div><div class="home">','</div><div class="home">'), '', '').replace(home(), dock('Space')+home()))

add('Space','Chọn cloud','Bước 1. Server giữ quyền truy cập của chủ; thành viên không cần tài khoản cloud (FR-11).', phone(B(
 hdr(14, '<span class="step">1 / 3</span>'),
 '<div class="t-xl" style="margin-top:16px">Lưu space ở đâu?</div>',
 '<div class="t-md mut" style="margin-top:8px">Dữ liệu đã mã hóa trước khi rời máy.</div>',
 '<div class="list" style="margin-top:22px">',
 '<div class="li" style="background:var(--jade-10);border-radius:20px 20px 0 0"><span class="logo" style="background:#2F6BC0">GD</span><div style="flex:1"><div class="t-md b">Google Drive</div><div class="t-sm dim">Đã kết nối · 15 GB trống</div></div><span class="radio on"></span></div>',
 '<div class="li"><span class="logo" style="background:#2A6FB0">OD</span><div style="flex:1"><div class="t-md b">OneDrive</div><div class="t-sm dim">Chưa kết nối</div></div><span class="radio"></span></div>',
 '<div class="li"><span class="logo" style="background:#3A3F47">iC</span><div style="flex:1"><div class="t-md b" style="color:var(--tx2)">iCloud</div><div class="t-sm dim">Chỉ dùng để sao lưu két</div></div>'+chip('Không dùng','n')+'</div>',
 '<div class="li"><span class="logo" style="background:#2C7D6A">AP</span><div style="flex:1"><div class="t-md b">Cloud của ứng dụng</div><div class="t-sm dim">Gói trả phí</div></div><span class="radio"></span></div></div>',
 note('App xin quyền thư mục riêng của app trên cloud đã chọn. Người được mời không thấy email cloud của bạn.','', 'shield','margin-top:14px'),
 '<div class="spacer"></div><div class="btns">', btn('Tiếp tục','primary',16), '</div>')))

def opt(t,s,i,on=False): return f'<div class="opt {"on" if on else ""}"><div class="oi">{ic(i)}</div><div><div class="t-md b">{t}</div><div class="t-sm dim">{s}</div></div><span class="radio"></span></div>'
add('Space','Chế độ truy cập','Bước 2. Ba chế độ của FR-08; mặc định đếm hạn từ lúc thành viên tham gia (O5).', phone(B(
 hdr(15, '<span class="step">2 / 3</span>'),
 '<div class="t-xl" style="margin-top:16px">Người kia xem<br>khi nào?</div>',
 '<div class="col" style="gap:8px;margin-top:20px">', opt('Tự do','Bất cứ khi nào có mạng','globe'), opt('Cùng online','Chỉ khi bạn đồng ý từng lần','wifi'), opt('Theo thời hạn','Hết hạn thì ngừng xem','hourglass',True), '</div>',
 '<div class="pills" style="margin-top:12px"><span>1 giờ</span><span>24 giờ</span><span class="on">7 ngày</span><span>30 ngày</span><span>Tự đặt</span></div>',
 '<div class="t-sm dim" style="margin-top:10px">Đếm từ lúc người kia tham gia · <span class="jade b">Đổi</span></div>',
 '<div class="spacer"></div><div class="btns">', btn('Tiếp tục','primary',17), '</div>')))

add('Space','Xác nhận tạo space','Bước 3. Nêu giới hạn trước khi tạo: quota tổng 5 GiB, bản độc lập, không bảo đảm chống sao chép (FR-04).', phone(B(
 hdr(16, '<span class="step">3 / 3</span>'),
 '<div class="field" style="margin-top:12px;height:60px"><span class="t-lg">Đà Lạt tháng 11</span><span class="caret" style="margin-left:2px"></span></div>',
 lst(li('Lưu trên','Google Drive của bạn','cloud'), li('Chế độ','7 ngày từ lúc tham gia','hourglass'),
     li('Watermark','', 'eyeoff', right='<span class="toggle"></span>'), li('Khi xóa','Giữ 24 giờ để khôi phục','undo'), style='margin-top:14px'),
 note('Quota gói miễn phí 5 GiB cho tổng các space bạn sở hữu; thành viên đóng góp tối đa 1,25 GiB. Bản trong space độc lập với bản gốc trong két. App chặn tải về và báo khi phát hiện chụp màn hình, nhưng không ngăn được việc quay bằng máy khác. Thu hồi chặn quyền xem mới ngay; nội dung đang mở có thể còn xem tối đa 90 giây, phiên khóa trong 5 phút.','g','alert','margin-top:14px'),
 '<div class="spacer"></div><div class="btns">', btn('Tạo space và mời','primary',18), '</div>')))

add('Space','Gửi lời mời','Lời mời 72 giờ, dùng 1 lần, không chứa khóa (FR-05).', phone(B(
 hdr(17, f'<button type="button" class="t-sm b red"{G(14)}>Hủy lời mời</button>', 'x'),
 '<div class="t-xl" style="margin-top:12px">Mời một người</div>',
 '<div class="t-md mut" style="margin-top:6px">Gửi link hoặc cho họ quét mã. Đừng chuyển tiếp link cho người khác. Lời mời không mở được nội dung — bạn còn phải xác minh họ.</div>',
 '<div style="margin-top:22px">'+qr()+'</div>',
 '<div class="row" style="justify-content:center;margin-top:14px">'+chip('Hết hạn sau 71:59 · dùng 1 lần','g','clock')+'</div>',
 '<div class="field" style="margin-top:16px">'+ic('link','s')+'<span class="mono t-sm" style="flex:1">app.duetvault.nttung.dev/i/7QX2-M9KD</span>'+ic('copy','s')+'</div>',
 '<div class="spacer"></div><div class="btns">', btn('Chia sẻ lời mời','primary',19,'share'), '</div>',
 f'<button type="button" class="t-sm dim" style="text-align:center;margin-bottom:4px"{G(25)}>Xem phía người được mời →</button>')))

add('Space','Xác minh người được mời','Chủ chỉ cấp khóa sau khi mã an toàn khớp (FR-05).', phone(B(
 hdr(18, '<span class="t-sm dim">Lời mời còn <span class="mono">71:42</span></span>', 'x'),
 '<div class="row" style="margin-top:14px;gap:12px"><span class="avatar av-m" style="width:48px;height:48px;font-size:15px">M</span><div><div class="t-lg">Xác minh Minh</div><div class="t-sm dim">m•••@example.com muốn tham gia</div></div></div>',
 '<div class="t-md mut" style="margin-top:20px">Gọi cho Minh và đọc to mã này. Hai máy phải hiện giống hệt nhau.</div>',
 '<div class="code mono" style="margin-top:16px">'+''.join(f'<span>{c}</span>' for c in '4821 0937 5512 7740 1068 3395 8204 6619'.split())+'</div>',
 note('Không khớp nghĩa là có thể có người chen giữa. Đừng cấp quyền.','', 'shield','margin-top:16px'),
 '<div class="spacer"></div><div class="btns">', btn('Khớp — cấp quyền giải mã','primary',20,'check'), btn('Không khớp','plain',14,style='color:var(--red)'), '</div>')))

add('Space','Nội dung space','Lưới nội dung, ai thêm mục nào, và lối vào thêm từ két (FR-07).', phone(B(
 hdr(14, ibtn('more', 23, 'Thêm tùy chọn, tới màn Quản lý space')),
 '<div class="t-xl">Đà Lạt tháng 11</div>',
 '<div class="row" style="margin-top:10px;gap:6px">'+chip('Còn 5 ngày','', 'hourglass')+'<div class="stack"><span class="avatar av-t" style="width:28px;height:28px">T</span><span class="avatar av-m" style="width:28px;height:28px">M</span></div><span class="t-sm dim">Minh đang xem</span></div>',
 '<div class="row" style="margin-top:8px;gap:6px">'+chip('Demo: lỗi cloud','n',go=41)+chip('Demo: bị thu hồi','n',go=42)+'</div>',
 '<div class="row between" style="margin:18px 0 10px"><span class="t-sm b dim" style="letter-spacing:.06em">142 MỤC · 1,8 GiB</span><button type="button" class="t-sm b jade"'+G(24)+'>Nhật ký</button></div>',
 tiles([2,5,1,9,3,6,8,4,7,1,5,2],22,{1:'2:14',6:'0:48'},{0:'av-t',1:'av-m',3:'av-m',4:'av-t',7:'av-m',9:'av-t'})),'','').replace(home(), f'<div class="fade-b"></div><div style="position:absolute;left:20px;right:20px;bottom:34px;z-index:4">{btn("Thêm từ két","primary",21,"plus")}</div>'+home()))

add('Space','Thêm từ két','Thấy trước dung lượng sau khi thêm; GPS được gỡ mặc định (§4.3a).', phone(B(
 hdr(20, '<span class="t-sm b dim">4 đã chọn</span>', 'x', '<span class="t-md b">Chọn từ két</span>'),
 '<div class="card" style="margin-top:12px;padding:14px"><div class="row between t-sm"><span class="mut">Dung lượng space</span><span class="mono b">2,3 / 5 GiB</span></div><div class="bar" style="margin-top:10px"><i style="width:36%"></i><u style="left:36%;width:10%"></u></div><div class="t-sm dim" style="margin-top:8px">Tính vào cloud của chủ space</div></div>',
 tiles([1,4,6,2,7,3,9,5,8,1,6,2],None,{4:'1:12'},picked=(0,2,4,6),sel=True,style='margin-top:12px'),
 '<div class="row between" style="margin-top:12px"><span class="t-sm mut">Gỡ vị trí GPS</span><span class="toggle"></span></div>',
 '<div class="spacer"></div><div class="btns">', btn('Thêm 4 mục vào space','primary',20), '</div>')))

add('Space','Xem video trong space','Giải mã từng khúc khi phát, tua được. Watermark mã ngắn + thời điểm (O6). Chạm vào video để giả lập chụp màn hình.', phone(
 '<div class="body" style="padding:0"></div>', bg=f'<button type="button" class="media"{G(31)} aria-label="Video trong space, chạm để giả lập chụp màn hình"><div class="scene"></div>'+''.join(f'<span class="wm mono" style="left:{x}px;top:{y}px">K7Q2 · 13/12 14:32</span>' for x,y in [(24,170),(150,330),(40,480)])+'</button><div class="scrim-t"></div><div class="scrim-b"></div>'
 ).replace(status(), status()+f'<div style="position:absolute;top:56px;left:20px;right:20px;z-index:3" class="row between">{ibtn('back', 20, 'Quay lại màn Nội dung space', focus_first=True)}<div style="text-align:center"><div class="t-md b">Đà Lạt tháng 11</div><div class="t-sm mut">Minh thêm · 18/11</div></div>{ibtn('info', 23, 'Thông tin, tới màn Quản lý space')}</div>').replace(home(), '<div style="position:absolute;left:20px;right:20px;bottom:40px;z-index:3"><div class="row between t-sm mono"><span>1:12</span><span class="mut">-2:01</span></div><div class="track"><u></u><i></i><b></b></div><div class="row" style="justify-content:center;gap:44px;margin-top:14px">'+ic('refresh','l')+'<div class="pbtn">'+ic('pause','l')+'</div>'+ic('arrow','l')+'</div><div class="row t-sm dim" style="justify-content:center;margin-top:18px">'+ic('eyeoff','s')+'App không có nút tải về/xuất; không ngăn được quay bằng máy khác</div></div>'+home()))

add('Space','Quản lý space','Ma trận quyền FR-06; công tắc là minh họa chưa bấm đổi — đổi quyền/thu hồi cần xác nhận + reauth máy chính gắn thao tác và đích.', phone(B(
 hdr(20, f'<button type="button" class="t-sm b jade"{G(24)}>Nhật ký</button>'),
 '<div class="t-xl">Quản lý</div>',
 '<div class="sec">Thành viên</div>',
 lst(li('Bạn','',None,None,'<span class="chip n">Chủ</span>',sub='Tùng',lead='<span class="avatar av-t">T</span>'), li('Minh','',None,None,chip('Online'),sub='Watermark <span class="mono">K7Q2</span> · khóa đã xác minh',lead='<span class="avatar av-m">M</span>')),
 '<div class="sec">Quyền của Minh — minh họa, chưa bấm đổi</div>',
 lst(li('Thêm ảnh/video',right='<span class="toggle"></span>'), li('Xóa mục do Minh thêm',right='<span class="toggle"></span>'), li('Xóa cả space',right='<span class="toggle off"></span>')),
 note('Công tắc minh họa, chưa bấm đổi. Đổi thật cần reauth máy chính gắn thao tác+đích, 1 lần. Thu hồi: xác nhận đích + reauth máy chính.','','shield','margin-top:8px;font-size:11.5px;line-height:1.42;padding:5px 12px'),
 '<div class="row" style="margin-top:4px">'+chip('Demo: xác nhận xóa space','n',go=43)+'</div>',
 '<div class="spacer"></div><div class="row" style="gap:8px;margin-bottom:6px">', btn('Chuyển chủ','alt',45,'swap',style='flex:1'), btn('Xác nhận + reauth, thu hồi Minh','danger',42,'usermin',style='flex:1;font-size:13px'), '</div>')))

add('Space','Nhật ký','Cả hai đều xem được; không ghi từng lượt xem, không có tên tệp (§11).', phone(B(
 hdr(23),
 '<div class="t-xl">Nhật ký</div>',
 '<div class="t-sm dim" style="margin-top:6px">Chủ xem 90 ngày · thành viên từ lúc tham gia · không ghi lượt xem · giờ Việt Nam</div>',
 '<div class="sec">Hôm nay</div>',
 '<div class="tl">',
 '<div class="ev ok"><div class="t-md"><b>Bạn</b> mở lại space cho Minh</div><div class="t-sm dim mono">14:40</div></div>',
 '<div class="ev bad"><div class="t-md"><b>Hệ thống</b> tạm khóa Minh — phát hiện chụp màn hình</div><div class="t-sm dim mono">14:32</div></div>',
 '<div class="ev"><div class="t-md"><b>Bạn</b> xóa 1 mục do Minh thêm</div><div class="t-sm dim">09:05 · khôi phục được đến 09:05 mai</div></div></div>',
 '<div class="sec">18 tháng 11</div><div class="tl">',
 '<div class="ev"><div class="t-md"><b>Minh</b> thêm 12 mục</div><div class="t-sm dim mono">21:17</div></div>',
 '<div class="ev ok"><div class="t-md"><b>Minh</b> tham gia — khóa đã xác minh</div><div class="t-sm dim mono">19:48</div></div></div>')))

# ---------------- Người được mời ----------------
add('Người được mời','Mở lời mời','Người nhận thấy đủ điều kiện trước khi tham gia (FR-05, FR-06).', phone(B(
 hdr(1, '', 'x'),
 '<div class="col center" style="margin-top:16px"><div class="stack"><span class="avatar av-t" style="width:56px;height:56px;font-size:20px">T</span><span class="avatar av-m" style="width:56px;height:56px;font-size:20px;box-shadow:0 0 0 3px var(--bg)">M</span></div>',
 '<div class="t-lg" style="margin-top:14px;text-align:center">Tùng mời bạn vào<br>“Đà Lạt tháng 11”</div></div>',
 lst(li('Xem trong 7 ngày','', 'hourglass', sub='Tính từ lúc bạn tham gia'), li('Lưu trên cloud của Tùng','', 'cloud', sub='Bạn không cần tài khoản cloud'),
     li('Tùng xóa được mục bạn thêm','', 'trash', sub='Bản gốc trong két của bạn vẫn còn'), li('Chụp màn hình có thể bị phát hiện và báo','', 'eyeoff', sub='Watermark mã ngắn; chủ thấy trạng thái online và nhật ký'), style='margin-top:20px'),
 '<div class="t-sm dim" style="margin-top:12px">Gói miễn phí: đây là space thứ <span class="mono">3/3</span> bạn tham gia.</div>',
 '<div class="spacer"></div><div class="btns">', btn('Tham gia','primary',26), btn('Từ chối','plain',14), '</div>')))

add('Người được mời','Đối chiếu mã','Phía người được mời: đọc cùng mã với chủ rồi chờ chủ cấp khóa.', phone(B(
 hdr(25),
 '<div class="t-xl" style="margin-top:8px">Đối chiếu với Tùng</div>',
 '<div class="t-md mut" style="margin-top:8px">Tùng sẽ đọc một dãy số. Chỉ khi giống hệt dãy dưới đây, Tùng mới cấp quyền.</div>',
 '<div class="code mono" style="margin-top:18px">'+''.join(f'<span>{c}</span>' for c in '4821 0937 5512 7740 1068 3395 8204 6619'.split())+'</div>',
 '<div class="card row" style="margin-top:18px;gap:12px"><span class="badge" style="width:44px;height:44px;border-radius:14px">'+ic('clock')+'</span><div><div class="t-md b">Đang chờ Tùng xác nhận</div><div class="t-sm dim">Bạn sẽ được báo khi vào được space</div></div></div>',
 '<div class="spacer"></div><div class="btns">', btn('Tùng đã xác nhận (giả lập)','alt',14), '</div>')))

# ---------------- Quy tắc truy cập ----------------
add('Quy tắc truy cập','Cùng online — thành viên','Chỉ xem khi chủ chấp thuận từng phiên (FR-08 iii).', phone(B(
 hdr(14, '<span class="avatar av-h">H</span>'),
 '<div class="t-xl">Hai đứa mình</div>',
 '<div class="row" style="margin-top:10px;gap:6px">'+chip('Cùng online','', 'wifi')+chip('Hân offline · 5 phút trước','n')+'</div>',
 '<div style="position:relative;margin-top:18px;border-radius:18px;overflow:hidden">'+tiles([5,2,8,1,6,3,9,4,7],style='filter:blur(14px);transform:scale(1.05)')+f'<div style="position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;background:rgba(11,12,14,.35)"><span class="badge">{ic("lock","l")}</span><div class="t-md b" style="margin-top:12px">Chờ Hân cho phép</div></div></div>',
 '<div class="t-sm mut" style="margin-top:14px">Hân sẽ nhận yêu cầu và chọn cho xem hay không. Phiên kết thúc khi một trong hai rời app.</div>',
 '<div class="spacer"></div><div class="btns">', btn('Gửi yêu cầu xem','primary',28,'hand'), '</div>')))

add('Quy tắc truy cập','Cùng online — chủ','Trên máy chủ space: chấp thuận hoặc từ chối từng phiên.', phone(
 B('<div class="t-xl" style="margin-top:44px">Space</div>'+scard('Hai đứa mình','Bạn là chủ · 37 mục',chip('Cùng online','', 'wifi'),None,'<span class="avatar av-m">M</span>',2,5)),
 bg='').replace(home(), f'<div class="dim-bg"></div><div class="sheet"><div class="grab"></div><div class="row" style="gap:12px"><span class="avatar av-m" style="width:48px;height:48px;font-size:15px">M</span><div><div class="t-lg">Minh muốn xem</div><div class="t-sm dim">“Hai đứa mình” · Pixel 9 đã xác minh</div></div></div><div class="t-md mut" style="margin-top:14px">Minh chỉ xem được khi bạn vẫn mở app. Bạn có thể dừng bất cứ lúc nào.</div><div class="btns" style="margin-top:18px">{btn("Cho xem","primary",14,"check")}{btn("Từ chối","plain",14,focus_first=True)}</div><div class="home"><i></i></div></div>'))

add('Quy tắc truy cập','Hết hạn — thành viên','Hết hạn thì ngừng xem; chỉ chủ gia hạn được (FR-08).', phone(B(
 hdr(14),
 '<div style="height:40px"></div>', dial('hourglass'),
 '<div class="t-xl" style="margin-top:32px;text-align:center">“Kỷ niệm 1 năm”<br>đã hết hạn</div>',
 '<div class="t-md mut" style="margin-top:10px;text-align:center">Hạn xem 30 ngày đã kết thúc lúc 08:00 hôm nay. Chỉ An gia hạn được.</div>',
 '<div class="spacer"></div><div class="btns">', btn('Rời space','alt',33,'door'), '</div>',
 f'<button type="button" class="t-sm dim" style="text-align:center;margin-bottom:4px"{G(30)}>Xem phía chủ space →</button>')))

add('Quy tắc truy cập','Hết hạn — chủ gia hạn','Chủ gia hạn hoặc xóa cho cả hai (FR-08, FR-14).', phone(
 B('<div class="t-xl" style="margin-top:44px">Space</div>'+scard('Kỷ niệm 1 năm','Bạn là chủ · 64 mục',chip('Hết hạn với Minh','g','clock'),None,'<span class="avatar av-m">M</span>',4,4)),
 bg='').replace(home(), f'<div class="dim-bg"></div><div class="sheet"><div class="grab"></div><span class="badge g">{ic("hourglass","l")}</span><div class="t-lg" style="margin-top:14px" data-focus-first tabindex="-1">Gia hạn cho Minh?</div><div class="t-md mut" style="margin-top:8px">Minh không xem được từ 08:00 hôm nay.</div><div class="pills" style="margin-top:16px"><span>24 giờ</span><span class="on">7 ngày</span><span>30 ngày</span><span>Tự đặt</span></div><div class="btns" style="margin-top:18px">{btn("Gia hạn 7 ngày","primary",20)}{btn("Xóa space","plain",14,style="color:var(--red)")}</div><div class="home"><i></i></div></div>'))

# ---------------- Sự cố & rời đi ----------------
add('Sự cố và rời đi','Phát hiện chụp màn hình','Nội dung bị che khi phát hiện được; tạm khóa chỉ người này trong space này (FR-10).', phone(
 '<div class="body" style="padding:0"></div>', bg='<div class="media"><div class="scene blurred"></div></div>'
 ).replace(home(), f'<div class="sheet"><div class="grab"></div><span class="badge r">{ic("alert","l")}</span><div class="t-lg" style="margin-top:14px">Đã phát hiện chụp màn hình</div><div class="t-md mut" style="margin-top:8px">“Đà Lạt tháng 11” đã tạm khóa với bạn. Khi phát hiện được và có mạng, Tùng sẽ được báo. Chỉ Tùng mở lại được.</div><div class="row t-sm dim" style="margin-top:12px;gap:8px">{ic("info","s")}Space và tài khoản khác không bị ảnh hưởng.</div><div class="btns" style="margin-top:18px">{btn("Đã hiểu","light",14)}</div><button type="button" class="t-sm dim" style="text-align:center;width:100%"{G(32)}>Xem phía chủ space →</button><div class="home"><i></i></div></div>'))

add('Sự cố và rời đi','Chủ nhận báo chụp màn hình','Chủ quyết định mở lại hoặc thu hồi; nói rõ ảnh có thể đã được lưu (FR-10).', phone(B(
 hdr(14),
 '<span class="badge r" style="margin-top:12px">'+ic('alert','l')+'</span>',
 '<div class="t-xl" style="margin-top:16px">Minh vừa chụp<br>màn hình</div>',
 '<div class="t-md mut" style="margin-top:8px">“Đà Lạt tháng 11” · hôm nay 14:32 · khi đang xem 1 video</div>',
 lst(li('Trạng thái','', 'lock', right=chip('Đã tạm khóa Minh','r')), li('Watermark trên ảnh chụp','', 'eyeoff', right='<span class="mono b">K7Q2</span>'), style='margin-top:20px'),
 note('Ảnh chụp có thể đã được lưu trên máy Minh. Tạm khóa chỉ ngăn xem tiếp, không xóa được ảnh đã chụp.','g','alert','margin-top:14px'),
 '<div class="spacer"></div><div class="btns">', btn('Mở lại cho Minh','alt',23), btn('Thu hồi Minh','danger',23,'usermin'), '</div>')))

add('Sự cố và rời đi','Rời space','Thành viên chọn giữ hoặc xóa tệp mình đã thêm (FR-06).', phone(B(
 hdr(29, '', 'x'),
 '<span class="badge" style="margin-top:12px">'+ic('door','l')+'</span>',
 '<div class="t-xl" style="margin-top:16px">Rời “Kỷ niệm 1 năm”?</div>',
 '<div class="t-md mut" style="margin-top:8px">Bạn đã thêm 9 mục vào space này.</div>',
 '<div class="col" style="gap:8px;margin-top:20px">', opt('Giữ lại cho An','9 mục vẫn ở trong space','check',True), opt('Xóa các mục tôi đã thêm','Space giữ 24 giờ — An có thể khôi phục','trash'), '</div>',
 note('Bản gốc trong két của bạn không bị ảnh hưởng. Sau khi rời, bạn không nhận thông báo của space này nữa.','', 'shield','margin-top:14px'),
 '<div class="spacer"></div><div class="btns">', btn('Rời space','danger',14,'door'), '</div>')))

add('Sự cố và rời đi','Khôi phục trong 24 giờ','Chỉ chủ thấy. Hết giờ thì không khôi phục được, kể cả khi cloud lỗi (FR-14).', phone(B(
 hdr(14),
 '<span class="badge g" style="margin-top:12px">'+ic('trash','l')+'</span>',
 '<div class="t-xl" style="margin-top:16px">Space đã bị xóa</div>',
 '<div class="t-md mut" style="margin-top:8px">Bạn đã xóa “Đà Lạt tháng 11” lúc 09:12 sau khi xác thực lại. Space đã đóng với cả hai.</div>',
 '<div class="card" style="margin-top:20px;text-align:center"><div class="t-sm dim">Còn khôi phục được trong</div><div class="countdown mono" style="margin-top:4px">18:42:10</div><div class="t-sm dim">theo giờ máy chủ</div></div>',
 note('Khôi phục trong hạn thì Minh quay lại với quyền cũ. Hết hạn, hệ thống xóa gồm bản phía cloud khi xác minh được; cựu thành viên mặc định không nhận thông báo.','', 'info','margin-top:14px'),
 '<div class="spacer"></div><div class="btns">', btn('Khôi phục space','primary',20,'undo'), btn('Để hệ thống xóa','plain',14), '</div>')))

# ---------------- Máy mới & cài đặt ----------------
add('Máy mới và cài đặt','Mở két trên máy mới','Mất máy hoặc đổi máy: ba cách mở két (FR-02, FR-02a, FR-13).', phone(B(
 hdr(1),
 '<div class="t-xl" style="margin-top:8px">Mở két trên<br>máy này</div>',
 '<div class="t-md mut" style="margin-top:8px">Đã đăng nhập b•••@example.com. Đăng nhập thôi chưa mở được két.</div>',
 '<div class="col" style="gap:8px;margin-top:22px">',
 f'<button type="button" class="opt"{G(38)}><div class="oi">{ic("phone")}</div><div><div class="t-md b">Chuyển từ máy cũ</div><div class="t-sm dim">Máy cũ còn dùng được · nhanh nhất</div></div>{ic("chev","s",extra=" style=\"margin-left:auto;margin-top:12px;color:var(--tx3)\"")}</button>',
 f'<button type="button" class="opt on"{G(36)}><div class="oi">{ic("cloud")}</div><div><div class="t-md b">Từ bản sao lưu</div><div class="t-sm dim">Google Drive · cần mật khẩu két</div></div>{ic("chev","s",extra=" style=\"margin-left:auto;margin-top:12px\"")}</button>',
 f'<button type="button" class="opt"{G(5)}><div class="oi">{ic("key")}</div><div><div class="t-md b">Dùng khóa khôi phục</div><div class="t-sm dim">Khi quên mật khẩu két</div></div>{ic("chev","s",extra=" style=\"margin-left:auto;margin-top:12px;color:var(--tx3)\"")}</button></div>',
 note('Máy mới sẽ thành máy chính. Máy cũ bị thu hồi khi kết nối lại; máy cũ đang offline có thể vẫn mở két cục bộ tới lúc đó.','g','alert','margin-top:14px'))))

add('Máy mới và cài đặt','Khôi phục từ sao lưu','Tải bản sao lưu đã mã hóa rồi giải mã trên máy.', phone(B(
 hdr(35),
 '<div class="t-xl" style="margin-top:8px">Khôi phục két</div>',
 lst(li('Bản sao lưu','', 'cloud', right='<span class="val">12/12 · 22:10</span>', sub='Google Drive · 38,2 GB'), style='margin-top:18px'),
 '<div class="field focus" style="margin-top:12px">'+ic('lock','s')+'<span class="mono" style="letter-spacing:.2em">••••••••••••••</span></div>',
 '<div class="card" style="margin-top:18px"><div class="row between"><span class="t-md b">Đang tải và giải mã</span><span class="t-md b mono">41%</span></div><div class="bar" style="margin-top:12px"><i style="width:41%"></i></div><div class="row between t-sm dim" style="margin-top:8px"><span class="mono">15,7 / 38,2 GB</span><span>còn ~22 phút</span></div></div>',
 '<div class="t-sm dim" style="margin-top:12px">Có thể dùng app trong lúc chờ. Ảnh hiện dần khi giải mã xong.</div>',
 '<div class="spacer"></div><div class="btns">', btn('Mở két','primary',9), '</div>')))

add('Máy mới và cài đặt','Cài đặt','Máy chính, sao lưu, khóa khôi phục ở nhóm đầu; toggle Face ID là minh họa — đổi cần xác thực.', phone(B(
 '<div class="t-xl" style="margin-top:14px">Cài đặt</div>',
 '<div class="card row" style="margin-top:12px;gap:12px;padding:14px"><span class="avatar av-t" style="width:44px;height:44px;font-size:15px">T</span><div style="flex:1"><div class="t-md b">Tùng</div><div class="t-sm dim">b•••@example.com · Miễn phí</div></div>'+chip('Nâng cấp','g',go=44)+'</div>',
 '<div class="sec" style="margin:14px 4px 6px">Két</div>',
 lst(li('Máy chính','iPhone 12','phone',38), li('Sao lưu','2 bản · 2 giờ trước','cloud',53), li('Khóa khôi phục','', 'key',54,right='<span class="val">Minh họa: khớp<br>lúc kiểm tra</span>')),
 '<div class="sec" style="margin:14px 4px 6px">Bảo mật</div>',
 lst(li('Mở bằng Face ID','', 'face',right='<span class="toggle"></span>',sub='Minh họa chưa bấm đổi · bật/tắt cần xác thực'), li('Thiết bị tin cậy','2','shield',52,sub='Thu hồi cần reauth gắn đích thiết bị')),
 '<div class="row" style="margin-top:12px;gap:4px;flex-wrap:wrap"><span class="t-sm dim">Demo:</span>'+chip('Đổi email','n',go=49,style='padding:0 8px')+chip('Xóa tài khoản','n',go=47,style='padding:0 8px')+chip('Thông báo','n',go=51,style='padding:0 8px')+'</div>', style='padding-bottom:80px'), '', '').replace(home(), dock('Cài đặt')+home()))

add('Máy mới và cài đặt','Chuyển két sang máy mới','QR ghép cặp, mạng cục bộ; relay khi không cùng mạng (FR-02a).', phone(B(
 hdr(37),
 '<div class="t-xl" style="margin-top:8px">Chuyển két</div>',
 '<div class="row" style="margin-top:28px;gap:14px;justify-content:center"><span class="badge">'+ic('phone','l')+'</span><div style="width:80px;height:1px;background:repeating-linear-gradient(90deg,var(--jade) 0 6px,transparent 6px 12px)"></div><span class="badge" style="background:var(--jade);color:var(--jade-ink);border:none">'+ic('phone','l')+'</span></div>',
 '<div class="row t-sm dim" style="justify-content:center;gap:56px;margin-top:8px"><span>iPhone 12</span><span>Pixel 9</span></div>',
 '<div class="card" style="margin-top:22px"><div class="row between"><span class="t-md b">Đang chuyển</span><span class="t-md b mono">26%</span></div><div class="bar" style="margin-top:12px"><i style="width:26%"></i></div><div class="row between t-sm dim" style="margin-top:8px"><span class="mono">9,9 / 38,2 GB</span><span>~14 phút</span></div><div style="margin-top:12px">'+chip('Cùng Wi‑Fi · mã hóa đầu cuối','', 'wifi')+'</div></div>',
 '<div class="col" style="gap:12px;margin-top:18px">',
 f'<div class="row t-md"><span class="check">{ic("check")}</span>Ghép cặp bằng QR</div>',
 '<div class="row t-md"><span class="check" style="background:transparent;border:1.5px solid var(--jade)"></span>Chuyển dữ liệu đã mã hóa</div>',
 f'<div class="row t-md dim"><span class="check off"></span>Máy mới thành máy chính</div></div>',
 '<div class="spacer"></div>',
 '<div class="t-sm dim" style="text-align:center;margin-bottom:6px">Không cùng mạng? <span class="jade b">Chuyển qua relay</span></div>')))

# ---------------- Trạng thái phụ & gói (spec 1.20) ----------------
add('Trạng thái phụ','Két trống','Trạng thái trống của két: một hành động duy nhất, không hứa quá.', phone(B(
 hdr(9, f'<div class="iconbtn">{ic("lock")}</div>'),
 '<div class="t-xl">Két</div>',
 '<div style="height:72px"></div>', dial('image'),
 '<div class="t-lg" style="margin-top:28px;text-align:center">Két chưa có gì</div>',
 '<div class="t-md mut" style="margin-top:8px;text-align:center">Nhập ảnh/video từ thư viện máy. Nội dung được mã hóa ngay trên máy trước khi lưu.</div>',
 '<div class="spacer"></div><div class="btns">', btn('Nhập từ thư viện','primary',10,'plus'), '</div>')))

add('Trạng thái phụ','Space trống','Chưa có space nào: nêu suất gói miễn phí owned 1 / joined 3.', phone(B(
 hdr(14, ibtn('plus', 15, 'Tạo space mới, tới màn Chọn cloud', style='background:var(--jade);color:var(--jade-ink);border:none')),
 '<div class="t-xl">Space</div>',
 '<div class="t-sm dim" style="margin-top:6px">Gói miễn phí · sở hữu <span class="mono">0/1</span> · tham gia <span class="mono">0/3</span></div>',
 '<div style="height:72px"></div>', dial('users'),
 '<div class="t-lg" style="margin-top:28px;text-align:center">Chưa có space nào</div>',
 '<div class="t-md mut" style="margin-top:8px;text-align:center">Tạo space để chia sẻ cho một người, hoặc mở lời mời bạn nhận được.</div>',
 '<div class="spacer"></div><div class="btns">', btn('Tạo space','primary',15,'plus'), btn('Tôi có lời mời','plain',25), '</div>')))

add('Trạng thái phụ','Lỗi mạng / cloud chủ','Cloud của chủ lỗi hoặc ngắt kết nối: không khẳng định dữ liệu còn nguyên phía cloud, không xem tiếp được (§13).', phone(B(
 hdr(20),
 '<span class="badge g" style="margin-top:12px">'+ic('cloud','l')+'</span>',
 '<div class="t-xl" style="margin-top:16px">Chưa tải được<br>nội dung</div>',
 '<div class="t-md mut" style="margin-top:8px">Có thể do máy bạn mất mạng, cloud của chủ space lỗi/hết dung lượng, hoặc chủ đã ngắt kết nối. App không lưu bản rõ thành tệp.</div>',
 lst(li('Trạng thái','', 'wifi', right=chip('Mất kết nối','g')), li('Mất mạng khi đang xem','', 'clock', sub='Nội dung ẩn sau 30 giây; bộ đệm không xem offline được'), style='margin-top:20px'),
 note('Có mạng và cloud của chủ hoạt động lại thì space mở lại. Nếu chủ đã xóa dữ liệu phía cloud của họ, app không khôi phục thay được.','g','alert','margin-top:14px'),
 '<div class="spacer"></div><div class="btns">', btn('Thử lại','primary',20,'refresh'), btn('Về danh sách space','plain',14), '</div>')))

add('Trạng thái phụ','Thu hồi khi đang xem','Nội dung đóng, giải thích trung thực độ trễ thu hồi: chặn cấp mới ngay, vé cũ tối đa 90 giây, phiên khóa trong 5 phút (CTO/AC-37).', phone(
 '<div class="body" style="padding:0"></div>', bg='<div class="media"><div class="scene blurred"></div></div>'
 ).replace(home(), f'<div class="sheet"><div class="grab"></div><span class="badge r">{ic("lock","l")}</span><div class="t-lg" style="margin-top:14px">Quyền xem đã bị thu hồi</div><div class="t-md mut" style="margin-top:8px">Chủ space đã thu hồi quyền của bạn. Quyền xem mới bị chặn ngay; nội dung đang mở có thể còn xem tối đa 90 giây và phiên khóa trong 5 phút.</div>{note("Nội dung bạn đã xem hoặc tự lưu trước đó không thu hồi lại được.","g","alert","margin-top:14px")}<div class="btns" style="margin-top:18px">{btn("Đã hiểu","light",14)}</div><div class="home"><i></i></div></div>'))

add('Trạng thái phụ','Xác nhận xóa space','Cơ chế xóa chọn từ lúc tạo space (FR-04/FR-14): màn này nêu cơ chế đã cấu hình, không chọn lại lúc xóa; xóa space cần xác thực lại trên máy chính.', phone(B(
 hdr(20, '', 'x'),
 '<span class="badge r" style="margin-top:12px">'+ic('trash','l')+'</span>',
 '<div class="t-xl" style="margin-top:16px">Xóa “Đà Lạt tháng 11”?</div>',
 '<div class="t-md mut" style="margin-top:8px">Quyền xem mới đóng ngay khi bạn xác nhận; nội dung đang mở có thể còn xem tối đa 90 giây.</div>',
 lst(li('Cơ chế đã chọn khi tạo','', 'undo', right=chip('Giữ 24 giờ','g'), sub='Chỉ bạn khôi phục được; hết giờ hệ thống xóa, gồm bản phía cloud khi xác minh được'),
     li('Xác thực lại','', 'face', sub='Máy chính · trong 5 phút'), style='margin-top:20px'),
 note('Space cấu hình “xóa ngay” từ lúc tạo sẽ không có bước khôi phục này. Bản gốc trong két của mỗi người không bị ảnh hưởng.','', 'shield','margin-top:14px'),
 '<div class="spacer"></div><div class="btns">', btn('Xác thực và xóa space','danger',34,'trash'), btn('Không xóa','plain',20), '</div>')))

add('Trạng thái phụ','Gói và quota','P: quota 5 GiB byte canonical, owned 1/joined 3, trần thành viên 1,25 GiB; giá trả phí chưa công bố (O11/O12 của Smith).', phone(B(
 hdr(14),
 '<div class="t-xl">Gói và quota</div>',
 '<div class="card" style="margin-top:16px"><div class="row between"><span class="t-md b">Miễn phí</span>'+chip('Đang dùng')+'</div>',
 '<div class="row between t-sm" style="margin-top:14px"><span class="mut">Quota space sở hữu</span><span class="mono b">1,8 / 5 GiB</span></div>',
 '<div class="bar" style="margin-top:8px"><i style="width:36%"></i></div>',
 '<div class="t-sm dim" style="margin-top:8px">5 GiB = <span class="mono">5.368.709.120</span> byte ciphertext sau đệm, tính tổng các space bạn sở hữu.</div></div>',
 lst(li('Space sở hữu','1/1','users'), li('Space tham gia','3/3','users'), li('Trần đóng góp thành viên','1,25 GiB','shield',sub='Tối đa 25% quota space'), style='margin-top:14px'),
 '<div class="card" style="margin-top:14px"><div class="row between"><span class="t-md b">Trả phí</span>'+chip('Chưa công bố giá','g')+'</div>',
 '<div class="t-sm mut" style="margin-top:8px">Có thể gồm thêm dung lượng và cloud của ứng dụng. Giá, hạn mức và tính năng sẽ công bố trước khi bán.</div></div>',
 '<div class="spacer"></div><div class="btns">', btn('Đã hiểu','alt',14), '</div>')))

# ---------------- Chuyển chủ, tài khoản và sao lưu (P2) ----------------
def R(label, sub='', icon='info', right='', go=None):
    # Compact chỉ cho màn P2 (45-54): R/TT không dùng ở màn 1-44.
    o, c = ('<button type="button"', '</button>') if go else ('<div', '</div>')
    return (f'{o} class="li"{G(go)} style="padding:5px 10px;min-height:0;gap:8px">'
            f'<span class="ic2" style="width:24px;height:24px">{ic(icon,"s")}</span>'
            f'<div style="flex:1;min-width:0"><div style="font-size:12.5px;line-height:1.22;font-weight:600">{label}</div>'
            + (f'<div style="font-size:10.8px;line-height:1.32;color:var(--tx3);margin-top:1px">{sub}</div>' if sub else '')
            + f'</div>{right}{c}')
def TT(t, sub=''):
    return f'<div style="font-size:23px;font-weight:650;letter-spacing:-.02em;line-height:1.14;margin-top:4px">{t}</div>' + (f'<div class="mut" style="font-size:13px;line-height:1.38;margin-top:4px">{sub}</div>' if sub else '')

add('Chuyển chủ, tài khoản và sao lưu','Chuyển chủ space','M (FR-15): chuyển tự nguyện chờ Minh chấp nhận/cloud, không hạn 7 ngày, chủ cũ giữ quyền và hủy được; không nhảy sang màn chờ 7 ngày sau đóng tài khoản.', phone(B(
 hdr(23), TT('Chuyển chủ space','“Đà Lạt tháng 11” → Minh · m•••@example.com'),
 lst(R('Chờ tự nguyện (demo: đã gửi yêu cầu)','Chờ Minh chấp nhận + kết nối cloud đủ dung lượng. Không hạn 7 ngày; bạn vẫn là chủ, giữ quyền, hủy được, space dùng bình thường.','clock'),
     R('Chấp nhận + cloud đủ điều kiện mới chép','Minh chấp nhận, cloud server truy cập được (hoặc cloud ứng dụng trả phí), đủ dung lượng ước tính; chưa đủ: chưa chép, chưa chuyển.','cloud'),
     R('Lúc chép tạm chặn thêm/xóa nội dung','Chép bản mã, kiểm toàn vẹn từng đối tượng; đổi vai trò xong mới xóa bản cloud của bạn. Chưa xác nhận thành công: chưa xóa nguồn.','copy'),
     R('Suất sở hữu tính cả hai phía khi chờ','Minh chỉ tính suất từ lúc chấp nhận. Vượt suất/quota: khóa xử lý để hai bên chọn cách xử lý, không tự xóa dữ liệu.','users'),
     style='margin-top:12px'),
 note('Gửi yêu cầu cần reauth máy chính trong 5 phút, gắn thao tác chuyển chủ + đích space/Minh, dùng một lần.','','shield','margin-top:10px;font-size:11.5px;line-height:1.42;padding:10px 12px'),
 '<div class="spacer"></div><div class="btns">', btn('Gửi yêu cầu (demo — ở lại màn này)','primary',None,'swap',style='height:46px;font-size:13.5px'), btn('Hủy yêu cầu chuyển chủ (demo)','danger',None,style='height:46px'), '</div>')))

add('Chuyển chủ, tài khoản và sao lưu','Chờ chuyển chủ 7 ngày','M (FR-15): hạn 7 ngày chỉ khi chủ cũ đã đóng tài khoản; vào từ Thông báo (51) hoặc luồng đóng tài khoản, không từ chuyển tự nguyện (45).', phone(B(
 hdr(51), TT('Chờ chuyển chủ','Tùng đã đóng tài khoản khi đang chuyển “Đà Lạt tháng 11” cho Minh.'),
 '<div class="card" style="margin-top:10px;text-align:center;padding:10px"><div class="t-sm dim">Còn lại để kết nối cloud đủ dung lượng</div><div class="countdown mono" style="margin-top:2px;font-size:30px">6 ngày 04:12:33</div><div class="t-sm dim">giờ máy chủ · chỉ xem theo chính sách (chế độ/hạn/thu hồi vẫn áp); không thêm/xóa/chia sẻ/đổi cấu hình</div></div>',
 lst(R('Token chủ cũ qua token-broker, allowlist chép','Broker chỉ chép đúng đối tượng đã đăng ký của space này; không phải scope provider thu hẹp, không xem nội dung/việc khác.','key'),
     R('Cloud (demo: chưa đủ)','Chưa kết nối/thiếu dung lượng/quyền provider bị thu hồi: chưa chép được. Kết nối đủ dung lượng trước hạn.','cloud'),
     R('Hết hạn mà chưa chuyển được','Space bị xóa, không khôi phục được, không recovery hold; xóa nền ≤30 ngày từ lúc đóng, chỉ báo đã xóa khi provider xác nhận. Đã báo app + email; email không ghi hạn chót, hạn chỉ trong app thiết bị tin cậy.','trash'),
     style='margin-top:10px'),
 '<div class="spacer"></div><div class="btns">', btn('Kết nối cloud đủ dung lượng (demo)','primary',None,'cloud',style='height:46px'), btn('Xem space (chỉ xem theo chính sách)','alt',20,style='height:46px;font-size:13.5px'), '</div>')))

add('Chuyển chủ, tài khoản và sao lưu','Xóa tài khoản — rà soát','N (FR-15): rà soát từng phần trước khi đóng; chưa xóa gì ở bước này.', phone(B(
 hdr(37), TT('Xóa tài khoản','Rà soát trước khi đóng. Chưa xóa gì ở bước này.'),
 lst(R('Space bạn sở hữu (1)','Chuyển chủ cho thành viên hoặc xóa space. Thành viên chưa sẵn sàng chờ tối đa 7 ngày sau đóng (chỉ xem); hết hạn space bị xóa, không khôi phục được.','users'),
     R('Space bạn tham gia (3)','Giữ lại hoặc xóa tệp bạn đã thêm. Nếu space cấu hình giữ 24 giờ, chủ có thể khôi phục tệp bạn xóa trong hạn đó.','image'),
     R('Sao lưu két','Giữ bản sao lưu hoặc yêu cầu xóa. Riêng iCloud: app xóa từ máy này trước khi đóng nếu bạn chọn xóa; không xóa được sẽ báo để bạn tự xóa.','cloud'),
     R('Thuê bao','Đóng tài khoản không tự hủy gói trả phí và app không hứa hủy hay hoàn tiền thuê bao.','info'),
     style='margin-top:16px'),
 '<div class="row" style="margin-top:10px">'+chip('Demo: space chờ chuyển chủ sau khi đóng →','n',go=46)+'</div>',
 '<div class="spacer"></div><div class="btns">', btn('Tiếp tục đóng tài khoản','danger',48,'trash'), btn('Không xóa','plain',37), '</div>')))

add('Chuyển chủ, tài khoản và sao lưu','Đóng và xóa tài khoản','N (FR-15): đóng ngay, xóa nền tối đa 30 ngày từ closed_at; token giữ tới terminal/legal hold, email chỉ thả khi hết cách ly và xóa đã terminal.', phone(B(
 hdr(47), TT('Đóng và xóa tài khoản'),
 lst(R('Chỉ máy chính + reauth gắn thao tác/đích; đóng ngay','Thiết bị phụ/OTP-only không đóng được. Đóng ngay khi xác nhận, không mở lại: thu hồi phiên/thiết bị/push, chặn truy cập space. Két cục bộ máy chính + sao lưu chọn giữ còn nguyên — đóng không tự xóa chúng.','lock'),
     R('Xóa nền ≤30 ngày từ lúc đóng, không gia hạn','Chỉ báo “đã xóa” khi provider xác nhận từng mục (terminal); thất bại: nêu phần chưa xóa + cách bạn tự xóa. Quá 30 ngày chưa terminal: leo thang, không hủy token/thả email chỉ vì chạm mốc.','trash'),
     R('Token mã hóa chỉ-xóa, allowlist token-broker','Không phải scope provider; broker chỉ xóa đúng đối tượng đã đăng ký. Giữ token tới terminal; legal hold: token + email sang giữ pháp lý, không thả/hủy theo mốc thường.','key'),
     R('Email cách ly 30 ngày; mời/thông báo chờ hủy theo account ID','Chỉ thả email khi đồng thời hết cách ly + xóa terminal + không legal hold. Đăng ký lại cùng email = tài khoản/account ID mới: không nhận/chấp nhận mời/thông báo cũ, không nối dữ liệu cũ.','mail'),
     style='margin-top:10px'),
 '<div class="spacer"></div><div class="btns">', btn('Xác thực lại và đóng tài khoản','danger',1,'trash',style='height:46px'), btn('Hủy','plain',37,style='height:46px'), '</div>')))

add('Chuyển chủ, tài khoản và sao lưu','Đổi email','O (FR-02b): chọn đường trước — còn email cũ hiệu lực ngay, không qua chờ 72 giờ; mất email cũ mới sang màn chờ.', phone(B(
 hdr(37), TT('Đổi email — chọn đường','Email mới: e•••@example.com'),
 lst(R('Đường A · Còn email cũ: chỉ máy chính + reauth + OTP hai phía','OTP email cũ và email mới, hết hạn sau 10 phút; hiệu lực ngay khi hoàn tất, không sang màn chờ 72 giờ. Thiết bị phụ không đi đường này.','mail'),
     R('Đường B · Mất email cũ: thiết bị tin cậy + mật khẩu két + OTP email mới','Sinh trắc học một mình không đủ, không thay mật khẩu két. OTP hết hạn sau 10 phút; chờ 72 giờ mới hiệu lực.','shield'),
     R('Đường B · Mất email cũ: khóa khôi phục + OTP email mới','Khóa khôi phục không gửi lên máy chủ; máy chủ chỉ xác minh bằng vật liệu công khai sinh từ khóa (cơ chế chốt G2), không nhận khóa. Chờ 72 giờ mới hiệu lực.','key'),
     R('Không thiết bị tin cậy lẫn khóa khôi phục','Không đổi được email; không có hỗ trợ đổi thủ công.','alert'),
     style='margin-top:14px'),
 '<div class="spacer"></div><div class="btns">', btn('Đường A: OTP hai phía (demo — hiệu lực ngay)','alt',None,style='font-size:13.5px'), btn('Đường B: mất email cũ, bắt đầu chờ 72 giờ','primary',50,style='font-size:13.5px'), '</div>')))

add('Chuyển chủ, tài khoản và sao lưu','Chờ đổi email 72 giờ','O (FR-02b): chỉ đường mất email cũ mới tới đây; thiết bị tin cậy khác + reauth phòng thủ được, OTP đơn thuần không đủ.', phone(B(
 hdr(37), TT('Đang chờ đổi email','Đã báo email cũ/mới + thiết bị. Email không hạn chót; hạn chỉ trong app thiết bị tin cậy.'),
 '<div class="card" style="margin-top:10px;text-align:center;padding:10px"><div class="t-sm dim">Còn lại</div><div class="countdown mono" style="margin-top:2px;font-size:30px">71:12:40</div><div class="t-sm dim">theo giờ máy chủ</div></div>',
 lst(R('Tạm chặn trong lúc chờ','Thêm thiết bị · xuất két · xóa tài khoản · chuyển chủ/két · đổi cloud · tắt/đổi đích sao lưu · mời/xác nhận thành viên · passkey · mật khẩu két/khóa khôi phục · xóa space/tệp · đổi cấu hình space · đổi OAuth scope · đổi email nữa.','lock'),
     R('Vẫn dùng được + phòng thủ','Xem nội dung; tạo space chưa thành viên + upload chỉ máy chính, không mời ai. Phòng thủ (thiết bị tin cậy khác + reauth): hủy yêu cầu/khóa tài khoản/thu hồi phiên/thiết bị/thành viên — không bị chặn bởi chờ. OTP/email cũ đơn thuần không đủ.','shield'),
     R('Giới hạn + khi xong','Tối đa 3 lần/30 ngày, tính cả hủy/hết hạn/hoàn tất; cooldown 24 giờ sau hủy. Xong: thu hồi phiên email cũ; giữ passkey/thiết bị/khóa/gói theo account ID.','clock'),
     style='margin-top:10px'),
 '<div class="row" style="gap:6px;margin-top:8px">', btn('Hủy yêu cầu (demo)','alt',None,style='flex:1;height:40px;font-size:12px'), btn('Khóa tài khoản (demo)','alt',None,style='flex:1;height:40px;font-size:12px'), btn('Thu hồi phiên/thiết bị/thành viên (demo)','danger',None,style='flex:1.4;height:40px;font-size:12px'), '</div>',
 '<div class="spacer"></div><div class="btns">', btn('Về Cài đặt','plain',37,style='height:46px'), '</div>')))

add('Chuyển chủ, tài khoản và sao lưu','Thông báo','Q (§11): chỉ thiết bị tin cậy xem được, phiên OTP-only bị chặn; email không ghi hạn chót, hạn chỉ trong app thiết bị tin cậy.', phone(B(
 hdr(37), TT('Thông báo','Nhật ký nằm trong từng space. Chỉ thiết bị tin cậy xem được — OTP-only bị chặn.'),
 lst(R('Chuyển chủ chờ sau đóng tài khoản','Email + push bảo mật tới thiết bị tin cậy; email không hạn chót, hạn chỉ trong app.','swap',go=46),
     R('Đổi email đang chờ 72 giờ','Email + push bảo mật tới thiết bị tin cậy; email không hạn chót, hạn chỉ trong app.','mail',go=50),
     R('Sao lưu thất bại','Push máy chính; email khi 3 lần liên tục hoặc >7 ngày chưa sao lưu được.','cloud',go=53),
     R('Nội dung mới trong space','Push, tắt theo từng space; không email, không báo lượt xem.','bell'),
     R('Email bảo mật cốt lõi: không tắt được','Payload chỉ loại sự kiện + ID nội bộ; không ảnh/tên tệp/tên space/tên thành viên.','shield'),
     R('Cựu thành viên: mặc định không nhận','Chỉ gửi khi khớp dòng bảng quy tắc đóng + ID một lần. Minh họa chưa có dòng khớp → không gửi.','users'),
     style='margin-top:10px'),
 note('Residual G1: ops phê duyệt gửi cựu thành viên interim fail-closed — chưa đủ điều kiện/tách người phê duyệt: không gửi; chốt ở G1.','g','alert','margin-top:8px;font-size:11.5px;line-height:1.42;padding:10px 12px'),
 '<div class="spacer"></div><div class="btns">', btn('Về Cài đặt','alt',37,style='height:46px'), '</div>')))

add('Chuyển chủ, tài khoản và sao lưu','Thiết bị phụ','R (FR-02a): dock phụ chỉ Space/Thông báo/Thiết bị — không tab Két, không tab quản trị; chỉ xem space theo quyền.', phone(B(
 hdr(14), TT('Thiết bị phụ','Pixel 9 · tin cậy, không phải máy chính · dock dưới không tab Két/quản trị'),
 lst(R('Được làm','Đăng nhập, xem space theo quyền, nhận thông báo. Phòng thủ: thu hồi thiết bị đích cụ thể, reauth gắn thao tác + đích, một lần (gồm báo mất máy chính) — không mở két/nâng quyền.','check'),
     R('Không thấy két, không quản trị','Không thêm nội dung (chỉ máy chính), tạo space, xác nhận/thu hồi thành viên, phê duyệt thêm thiết bị. Nút xem space không mở két.','lock'),
     R('Trần 10 thiết bị; thêm ≤3 lần/24 giờ trượt','Kể cả khôi phục; lần 2 cảnh báo email + push máy chính, lần 4 chặn. Yêu cầu chờ 15 phút, một lần, đối chiếu fingerprint/nền tảng; lệch: hủy. OTP/passkey không cấp khóa két.','phone'),
     R('Khi thiết bị/thành viên bị thu hồi','Chặn vé/lease mới ngay; vé cũ ≤90 giây, phiên khóa trong 5 phút, byte hậu-thu-hồi ≤256 MiB/thiết bị/space. Đã xem/lưu trước: không thu hồi được. Locked: vé cũ 0 byte mới.','usermin'),
     style='margin-top:10px'),
 '<div class="spacer"></div><div class="row" style="gap:8px;margin-bottom:6px">', btn('Xem space trên thiết bị này','primary',14,style='flex:1.2;height:46px;font-size:13px'), btn('Thu hồi thiết bị đích (demo: reauth)','alt',None,style='flex:1;height:46px;font-size:13px'), '</div>', style='padding-bottom:104px')).replace(home(), dock_aux('Thiết bị')+home()))

add('Chuyển chủ, tài khoản và sao lưu','Sao lưu két','S (FR-13): danh sách bản theo miền lỗi + pin + xác minh gần nhất; máy chính hiện tại chỉ kiểm tra thử, khôi phục thật trên máy chính mới.', phone(B(
 hdr(37), '<div class="t-lg" style="margin-top:4px">Sao lưu két</div><div class="t-sm dim" style="margin-top:3px">Sàn 2 bản đã xác minh · cấu hình 2–5 + 1 đang ghi · không tính quota 5 GiB</div>',
 lst(R('Bản 1 · Google Drive — miền lỗi A','Hoàn chỉnh, xác minh 12/12 22:10 · đang ghim, pin tối đa 30 ngày tuyệt đối, không gia hạn/reset; purge thắng pin.','cloud'),
     R('Bản 2 · OneDrive — miền lỗi B','Hoàn chỉnh, xác minh gần nhất 11/12 21:40 · không ghim. Cùng một cloud = cùng miền lỗi: app cảnh báo, không tuyên bố chịu mất provider. Không xóa bản cuối trước khi bản mới xác minh xong.','cloud'),
     R('Khôi phục: máy này chỉ kiểm tra thử, không ghi đè','Máy chính hiện tại chỉ kiểm tra thử/đối chiếu, không ghi đè két đang dùng. Khôi phục thật chỉ trên máy chính mới, bằng mật khẩu két HOẶC khóa khôi phục (hai lựa chọn riêng); OTP/email không đủ. Cần cả dữ liệu sao lưu và khóa cất độc lập.','key'),
     R('Đổi đích là luồng riêng trong màn này (demo: đích mới 1/2 bản)','Reauth máy chính gắn thao tác + đích mới, thông báo email + push thiết bị tin cậy. Đích cũ giữ tới khi đích mới có ≥1 bản hoàn chỉnh; xong khi đạt sàn 2 theo miền lỗi. Tắt sao lưu: reauth + thông báo. Kiểm tra hằng ngày khi Wi‑Fi + sạc, không hứa đúng giờ.','swap'),
     style='margin-top:10px'),
 '<div class="row" style="margin-top:8px">'+chip('Máy chính mới: khôi phục thật →','n',go=35)+'</div>',
 '<div class="spacer"></div><div class="row" style="gap:8px;margin-bottom:6px">', btn('Kiểm tra thử trên máy này (demo, không ghi đè)','primary',None,style='flex:1.2;height:46px;font-size:12.5px'), btn('Đổi đích sao lưu (demo trong màn này)','alt',None,style='flex:1;height:46px;font-size:12.5px'), '</div>')))

add('Chuyển chủ, tài khoản và sao lưu','Kiểm tra lại khóa khôi phục','Reauth/mở két máy chính trước khi nhập; đối chiếu 8 nhóm trên máy; giới hạn thử/cooldown đã chốt CTO 22/12/2026 ghi ngay trên màn, chưa nối thật.', phone(B(
 hdr(37), TT('Kiểm tra khóa khôi phục','Reauth/mở két máy chính trước khi nhập (demo: đã mở); phụ/OTP-only không vào.'),
 '<div class="field focus" style="margin-top:8px;height:50px">'+ic('key','s')+'<span class="mono" style="font-size:13px;letter-spacing:.14em;line-height:1.45">•••• •••• •••• ••••<br>•••• •••• •••• ••••</span><span class="t-sm dim">8 nhóm như lúc tạo</span></div>',
 lst(R('Đối chiếu ngay trên máy','Theo thiết kế không gửi khóa lên máy chủ/không lưu lại. Tránh clipboard/chụp màn hình; OS/thiết bị bị can thiệp vẫn chụp/ghi ngoài kiểm soát app.','shield'),
     R('Demo khớp / không khớp','Khớp: chỉ lúc kiểm tra, không bảo đảm khôi phục về sau (phụ thuộc sao lưu + giữ khóa). Không khớp: kiểm tra bản ghi, không tự xoay; mất thật chưa nghi lộ: xoay khóa máy chính (mật khẩu két + reauth), đủ sàn sao lưu mới đã xác minh mới purge cũ — bọc lại chỉ ca này.','check'),
     R('Nghi khóa đã lộ: khác hẳn','Xoay epoch/DEK + mã hóa lại nội dung liên quan, hoặc Locked tới purge xác minh xong; không chỉ bọc lại. Thu hồi phiên/thiết bị liên quan trước phân phối khóa mới.','alert'),
     style='margin-top:8px'),
 note('Giới hạn thử đã chốt (CTO 22/12/2026), chưa nối thật: sai liên tiếp 1–4 không chờ; 5→15 phút, 6→1 giờ, 7→4 giờ, 8→12 giờ, từ 9→24 giờ trần; đúng/xoay khóa/30 ngày không sai thì reset; tối đa 1 lần thử đang bay, TTL 120 giây hết hạn tính 1 sai. Chỉ chặn đường khóa khôi phục, xoay bằng mật khẩu két vẫn đi được trong cooldown.','g','alert','margin-top:8px;font-size:11.5px;line-height:1.42;padding:10px 12px'),
 '<div class="spacer"></div><div class="btns">', btn('Kiểm tra trên máy (demo khớp/không khớp)','primary',None,'key',style='height:44px;font-size:13px'), btn('Về Cài đặt','plain',37,style='height:44px'), '</div>')))

assert len(S)==54, len(S)
for _n,_sec,_t,_d,_h in S: assert _h.count('data-focus-first')<=1, f'màn {_n} nhiều dấu focus-first'

# ---------- outputs ----------
HEAD = f'<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{{t}}</title><style>{CSS}{{extra}}</style></head><body>{defs}'

# gallery
GCSS = '''.page{max-width:1640px;margin:0 auto;padding:56px 32px 120px}
.page>header{max-width:760px;margin-bottom:24px}.page h1{font-size:32px;font-weight:650;letter-spacing:-.02em}.page>header p{margin-top:10px;color:var(--tx2);font-size:15px;line-height:1.5}
.secT{display:flex;align-items:baseline;gap:12px;margin:64px 0 28px;padding-bottom:14px;border-bottom:1px solid var(--line)}.secT h2{font-size:20px;font-weight:650}.secT span{font-size:12px;color:var(--tx3)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(360px,1fr));gap:48px 32px}
figure{display:flex;flex-direction:column;align-items:center;gap:16px}figcaption{max-width:340px;text-align:center}
.phone button:disabled{cursor:default;opacity:1;-webkit-text-fill-color:currentColor}
figcaption b{display:block;font-size:15px;font-weight:650}figcaption b em{font-style:normal;color:var(--jade);margin-right:6px}figcaption span{display:block;margin-top:4px;font-size:12px;color:var(--tx3);line-height:1.5}'''
g=[f'<div class="page"><header><h1>DuetVault — mockup v2</h1><p>Phong cách tối sang trọng. 54 màn hình theo spec v1.20, chia 9 luồng. Tên DuetVault chưa tra cứu thương hiệu chính thức; mockup nội bộ, dữ liệu giả. Ảnh là hình giữ chỗ. Xanh ngọc cho hành động và trạng thái an toàn, vàng cho cảnh báo, đỏ chỉ cho sự cố bảo mật. Bản bấm được: prototype.html.</p></header>']
cur=None
for n,sec,t,d,h in S:
    if sec!=cur:
        if cur: g.append('</div>')
        cnt=sum(1 for x in S if x[1]==sec)
        g.append(f'<div class="secT"><h2>{sec}</h2><span>{cnt} màn</span></div><div class="grid">'); cur=sec
    gh = re.sub(r'<button(?=[\s>])', '<button disabled', h)  # gallery chỉ để xem: disabled hết, không điểm Tab chết
    g.append(f'<figure><div class="phone">{gh}</div><figcaption><b><em class="mono">{n:02d}</em>{t}</b><span>{d}</span></figcaption></figure>')
g.append('</div></div></body></html>')
open(os.path.join(OUT,'mockup-app.html'),'w',encoding='utf-8').write(HEAD.replace('{t}','Mockup v2 — Két riêng tư').replace('{extra}',GCSS)+''.join(g))

# prototype
PCSS = '''.proto{display:grid;grid-template-columns:250px 360px 300px;gap:56px;justify-content:center;align-items:start;padding:36px 24px}
.side{max-height:calc(100vh - 72px);overflow:auto;padding-right:6px}.side h1{font-size:20px;font-weight:650}.side p{font-size:12px;color:var(--tx3);margin:8px 0 12px;line-height:1.5}
.side h3{font-size:12px;color:var(--jade);letter-spacing:.1em;text-transform:uppercase;margin:16px 10px 6px;font-weight:650}
.nav{display:flex;gap:10px;width:100%;text-align:left;border:none;background:transparent;padding:7px 10px;border-radius:10px;font:inherit;font-size:13px;color:var(--tx2);cursor:pointer}
.nav span{color:var(--tx3)}.nav:hover{background:var(--s1)}.nav.on{background:var(--tx);color:#0B0C0E}.nav.on span{color:rgba(11,12,14,.6)}
.view{width:100%;height:100%}.view>.screen{height:100%}[data-go]{cursor:pointer}
.hints [data-go]{outline:2px dashed rgba(106,219,190,.9);outline-offset:2px;animation:pulse 1.6s ease-in-out infinite}
@keyframes pulse{50%{outline-color:rgba(106,219,190,.2)}}
.info h2{font-size:20px;font-weight:650}.info p{font-size:14px;color:var(--tx2);line-height:1.55;margin-top:8px}
.ctrls{display:flex;flex-direction:column;gap:8px;margin-top:24px}.ctrls button{height:44px;border-radius:14px;border:1px solid var(--line);font:inherit;font-size:14px;font-weight:650;cursor:pointer;background:var(--s1);color:var(--tx)}
.ctrls label{display:flex;align-items:center;gap:8px;font-size:14px;margin-top:8px;color:var(--tx2)}.crumb{margin-top:24px;font-size:12px;color:var(--tx3);line-height:1.6}
@media (max-width:1040px){.proto{grid-template-columns:360px;gap:32px}.side{max-height:none;order:2}.info{order:1}.phone{order:0}}'''
nav=[];cur=None
for n,sec,t,d,h in S:
    if sec!=cur: nav.append(f'<h3>{sec}</h3>'); cur=sec
    nav.append(f'<button type="button" class="nav" data-jump="{n}"><span class="mono">{n:02d}</span>{t}</button>')
views=''.join(f'<div class="view" id="v{n}" hidden>{h}</div>' for n,sec,t,d,h in S)
caps=json.dumps([{"t":f"{n:02d} · {t}","d":d,"s":sec} for n,sec,t,d,h in S],ensure_ascii=False)
P=f'''<div class="proto"><aside class="side"><h1>DuetVault — prototype bấm được</h1><p>54 màn, 9 luồng. Mockup nội bộ, dữ liệu giả. Tên DuetVault chưa tra cứu thương hiệu chính thức. Bấm vùng có viền nét đứt để đi theo luồng, hoặc chọn màn trong danh sách.</p>{''.join(nav)}</aside>
<div class="phone">{views}</div>
<aside class="info"><h2 id="ttl"></h2><p class="t-sm dim" id="sec" style="margin-top:6px"></p><p id="dsc"></p><div class="ctrls"><button type="button" id="backBtn">← Quay lại màn trước</button><button type="button" id="restart">Bắt đầu lại</button><label><input type="checkbox" id="hint" checked> Hiện vùng bấm được</label></div><div class="crumb" id="crumb"></div></aside></div>
<script>
const CAPS={caps};let cur=1,hist=[];
function show(n,push=true){{if(!CAPS[n-1])return;if(push&&n!==cur)hist.push(cur);
document.querySelectorAll('.view').forEach(v=>v.hidden=v.id!=='v'+n);
document.querySelectorAll('.nav').forEach(b=>b.classList.toggle('on',+b.dataset.jump===n));
cur=n;const c=CAPS[n-1];sec.textContent='Luồng: '+c.s;ttl.textContent=c.t;dsc.textContent=c.d;
crumb.textContent=hist.length?('Đường đi: '+[...hist.slice(-6),n].join(' → ')):'';history.replaceState(null,'','#'+n);
const a=document.querySelector('.nav.on');if(a&&innerWidth>1040)a.scrollIntoView({{block:'nearest'}});}}
function focusFirst(n){{const v=document.querySelector('#v'+n);const f=v.querySelector('[data-focus-first]')||v.querySelector('[data-go]');if(f)f.focus();}}
document.addEventListener('click',e=>{{const g=e.target.closest('[data-go]');if(g){{e.preventDefault();const n=+g.dataset.go;show(n);if(e.detail===0)focusFirst(n);return}}const j=e.target.closest('[data-jump]');if(j)show(+j.dataset.jump);}});
backBtn.onclick=e=>{{if(hist.length){{const n=hist.pop();show(n,false);if(e.detail===0)focusFirst(n);}}}};
restart.onclick=e=>{{hist=[];show(1,false);if(e.detail===0)focusFirst(1);}};
hint.onchange=()=>document.body.classList.toggle('hints',hint.checked);document.body.classList.add('hints');
show(+(location.hash.slice(1))||1,false);
</script></body></html>'''
open(os.path.join(OUT,'prototype.html'),'w',encoding='utf-8').write(HEAD.replace('{t}','Prototype v2 — DuetVault').replace('{extra}',PCSS)+P)

# link check
gos=set(int(x) for x in re.findall(r'data-go="(\d+)"',''.join(h for *_,h in S)))
targets=sorted(gos); missing=[n for n in range(1,55) if n not in gos]
print('screens',len(S),'targets ok' if max(gos)<=54 else 'BAD', 'unreachable:',missing)
