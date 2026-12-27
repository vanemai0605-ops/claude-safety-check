"""Local guide that can continue while the agent is offline. No proxy controls."""
import errno
import importlib.util
from pathlib import Path
import queue
import socket
import sys
import threading
import time
import tkinter as tk

spec=importlib.util.spec_from_file_location("probe",Path(__file__).with_name("verify_firefox_disconnect.py"))
p=importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
events=queue.SimpleQueue()
shutdown=threading.Event()
started=threading.Event()
completed=threading.Event()
end_time=0
def status(heading,detail,tone="#acdcff"):
    events.put((heading,detail,tone))


def listening() -> bool | None:
    """Only a completed connection or an explicit refusal establishes a state."""
    try:
        with socket.socket() as s:
            # Give Winsock time to report a refused loopback connection.
            s.settimeout(2.5)
            code=s.connect_ex((p.LOCAL,p.PORT))
    except OSError:
        return None
    if code==0: return True
    if code in (errno.ECONNREFUSED, 10061): return False
    return None

def stop(reason):
    p.result["cancel"]=reason
    return False

def still_closed():
    state=listening()
    if state is None: return stop("port-state-unknown")
    if state is True: return stop("port-reopened-early")
    return True

def before(step):
    if shutdown.is_set() or p.result.get("cancel"): return False
    if step=="before": return True
    if step=="down_site":
        if p.result["steps"].get("before")!="response": return stop("baseline")
        status("现在请点 DigiLink「断开连接」","保持 Wi-Fi 开启。只需断开代理。\n看到「请重新连接」后马上恢复。\n若 10 秒仍没有新提示，请直接重连。","#ffcf82")
        until=min(time.monotonic()+32,end_time-29)
        while time.monotonic()<until and not shutdown.is_set():
            if listening() is False and not shutdown.wait(.3) and listening() is False:
                p.result["actualPortClosed"]=True
                status(f"已检测到 {p.PORT} 关闭，正在测试","约需 1 至 5 秒。请先不要重连。\n超过 10 秒请直接恢复 DigiLink。")
                return True
            shutdown.wait(.2)
        return stop("no-confirmed-port-closure")
    if step=="down_dns":
        return still_closed()
    if step=="after":
        until=min(end_time-4,time.monotonic()+24)
        while time.monotonic()<until and not shutdown.is_set():
            if listening() is True:
                if shutdown.wait(1.8): return False
                if listening() is not True: continue
                p.result["portReopened"]=True
                status(f"已检测到 {p.PORT} 恢复","正在重新访问普通测试页，请保持连接。")
                return True
            shutdown.wait(.25)
        return stop("reconnect-not-observed")
    return False

def after(step,value):
    if step in ("down_site","down_dns"):
        p.result[step+"Closed"]=still_closed()
        if not p.result[step+"Closed"]: return False
    if step=="down_dns":
        status("请重新连接 DigiLink","断线采样已结束。请点 DigiLink 的连接按钮。\n本窗口会自动复查恢复后的网页。","#6ee7bd")

def explain_failure():
    steps=p.result["steps"]
    reason=p.result.get("cancel")
    if reason=="trace-not-started":
        heading="Windows 事件记录启动失败" if (p.ROOT/"trace-result.json").exists() else "等待 Windows 事件记录超时"
        return heading,"尚未开始断线测试，请保持 DigiLink 连接。\n请核对管理员授权和诊断脚本版本，再从安心灯重试。"
    if reason=="baseline":
        heading="断开前访问测试页超时" if steps.get("before")=="timeout" else "断开前测试页无法访问"
        return heading,"请先保持 DigiLink 连接，确认 Firefox 能访问 example.com，再重试。"
    messages={
        "not-started":("等待开始超时","3 分钟内未点击开始。请准备好后重新打开测试。"),
        "closed-by-user":("测试已取消","未完成本轮验证。准备好后可从安心灯重新开始。"),
        "no-listener-at-start":(f"未检测到 DigiLink 端口 {p.PORT}",f"请连接 DigiLink，核对本地端口是否为 {p.PORT}，再重试。"),
        "port-state-unknown":("无法确认代理端口状态","本机检测超时或出错，未能确认端口关闭或恢复。请检查 DigiLink 连接后重试。"),
        "no-confirmed-port-closure":("未确认代理端口关闭",f"未能连续确认 {p.PORT} 已关闭。请核对端口，按提示断开 DigiLink，保持 Wi-Fi 开启。"),
        "port-reopened-early":("代理端口提前恢复","断线采样尚未结束。下次请等到提示重连，超过 10 秒请直接恢复连接。"),
        "reconnect-not-observed":("等待 DigiLink 重连超时",f"未能及时确认端口 {p.PORT} 恢复，无法复查网页。请检查连接后重试。"),
        "invalid-step-order":("测试页重复加载或顺序异常","本轮结果已作废。请重新测试，期间不要刷新测试页。"),
    }
    if reason in messages:
        return messages[reason]
    if steps.get("after") in ("failed","unexpected","timeout"):
        heading="重连后访问测试页超时" if steps["after"]=="timeout" else "重连后测试页仍无法访问"
        return heading,"代理端口已恢复，但未确认网页恢复。请检查 DigiLink 连接并重试。"
    for key,label in (("down_site","断线网页测试"),("down_dns","断线 DNS 测试")):
        if steps.get(key) in ("timeout","unexpected"):
            return label+("超时" if steps[key]=="timeout" else "结果异常"),"未能确认请求被阻止。请在网络稳定后重新测试。"
    if p.result.get("incomplete"):
        return "Firefox 测试未完成","临时浏览器测试遇到错误。请检查 Firefox 安装和本机诊断权限后重试。"
    return "测试记录不完整","无法核实全部步骤。请确认 DigiLink 已连接，再从安心灯重试。"

def worker():
    global end_time
    try:
        if not started.wait(180) or shutdown.is_set():
            stop("not-started")
            return
        initial=listening()
        if initial is not True:
            stop("no-listener-at-start" if initial is False else "port-state-unknown")
            return
        (p.ROOT/"user.ready").touch()
        status("请保持连接，等待诊断启动","如有 Windows PowerShell 管理员提示，\n请选择「是」。此时先不要断开。")
        until=time.monotonic()+55
        while not (p.ROOT/"trace.ready").exists():
            if shutdown.is_set() or (p.ROOT/"trace-result.json").exists() or time.monotonic()>until:
                stop("trace-not-started")
                return
            shutdown.wait(.15)
        p.result["trace"]=True
        end_time=time.monotonic()+80
        status("正在验证正常访问","请保持 DigiLink 连接。看到下一步提示再操作。")
        p.dns_control()
        p.before_step=before
        p.after_step=after
        p.run("live",[("before",p.test_names[5]),("down_site",p.test_names[3]),
                      ("down_dns",p.test_names[1]),("after",p.test_names[3])])
    except Exception as exc:
        p.result["incomplete"]=type(exc).__name__
    finally:
        if shutdown.is_set(): stop("closed-by-user")
        online=listening()
        if online is not True and not p.result.get("cancel") and p.result.get("portReopened"):
            p.result["portReopened"]=False
            stop("port-state-unknown" if online is None else "reconnect-not-observed")
        p.finish()
        good=p.result["steps"]==dict(before="response",down_site="failed",down_dns="failed",after="response")
        if online is True and good and not p.result.get("incomplete") and not p.result.get("cancel") and all(p.result.get(k) for k in ("actualPortClosed","down_siteClosed","down_dnsClosed","portReopened")):
            status("网络已恢复，网页测试完成","断线时测试页加载失败，重连后恢复。\n正在核对记录，最终结果请查看安心灯。","#6ee7bd")
        else:
            if any(p.result["steps"].get(k)=="response" and p.result.get(k+"Closed") for k in ("down_site","down_dns")):
                heading,detail,tone="断开后仍收到网页响应","请暂停使用受保护网页，先在安心灯核对断线保护。","#ffaf96"
            else:
                heading,detail=explain_failure()
                tone="#ffcf82"
            if online is not True:
                detail=heading+"。\n"+detail
                heading="请立即重新连接 DigiLink" if online is False else "请立即核对 DigiLink 连接"
            status(heading,detail,tone)
        completed.set()

root=tk.Tk()
root.title("ClaudeSafe · DigiLink 断线测试")
root.configure(bg="#152132",padx=22,pady=18)
root.attributes("-topmost",True)
root.resizable(False,False)
root.geometry("+22+80")
tk.Label(root,text="Firefox   /   本机断线测试",bg="#152132",fg="#b7c9dd",anchor="w",
         font=("Microsoft YaHei UI",10)).pack(fill="x")
title=tk.Label(root,text="先保存工作，关闭 Claude 网页",bg="#152132",fg="#acdcff",anchor="w",
               font=("Microsoft YaHei UI",14,"bold"),wraplength=440,justify="left")
title.pack(fill="x",pady=(11,8))
desc=tk.Label(root,text="保持联网，按提示手动断开并重连 DigiLink。\n临时 Firefox 将访问 example.com、example.org 及子域名，可跟随重定向。\n需授权短时系统级 DNS 和网络事件记录。\n原始记录会尝试清理，仅保留本机测试结论。\n其他应用可能断网，请先保存工作。",
              bg="#152132",fg="#f4f6fa",justify="left",anchor="w",wraplength=440,height=7,font=("Microsoft YaHei UI",11))
desc.pack(fill="x")
def start():
    button.configure(state="disabled",text="测试进行中，请留意上方提示")
    started.set()
def close():
    if completed.is_set(): root.destroy(); return
    shutdown.set()
    stop("closed-by-user")
    started.set()
    title.configure(text="正在结束。如已断开，请重连 DigiLink")
    button.configure(state="disabled")
button=tk.Button(root,text="准备好了，开始检查",font=("Microsoft YaHei UI",11,"bold"),
                 command=start,bg="#c1e0ff",fg="#0b2138",disabledforeground="#364962",relief="flat",pady=6)
button.pack(fill="x",pady=(10,0))
root.protocol("WM_DELETE_WINDOW",close)
def tick():
    while not events.empty():
        h,d,c=events.get()
        title.configure(text=h,fg=c)
        desc.configure(text=d)
    if completed.is_set() and events.empty():
        button.configure(text="关闭",state="normal",command=close)
        root.after(11000 if listening() is True else 60000,root.destroy)
        return
    root.after(110,tick)
threading.Thread(target=worker,daemon=True).start()
tick()
root.mainloop()
