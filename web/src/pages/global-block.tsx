import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { toast } from 'sonner'
import { AlertTriangle, House, Info, ShieldCheck, Smartphone, X } from 'lucide-react'
import { useApi } from '@/lib/hooks'
import { runAction } from '@/lib/actions'
import { ago } from '@/lib/format'
import type { Device, ForwardTarget, GlobalBlock } from '@/lib/types'
import { cn } from '@/lib/utils'
import { PageHeader } from '@/components/layout'
import { Empty, ErrorBox, Pill, Section } from '@/components/common'
import { DevicePicker } from '@/components/pickers'
import { TargetPicker, customTarget } from '@/components/policy'
import { useUnsaved } from '@/components/unsaved'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Switch } from '@/components/ui/switch'

type Form = Pick<GlobalBlock, 'enabled' | 'targets' | 'exempt' | 'force_dns'>
const pick = (g: GlobalBlock): Form => ({ enabled: g.enabled, targets: g.targets, exempt: g.exempt, force_dns: g.force_dns })
const devName = (d?: Device) => d?.name || d?.static_name || d?.hostname || ''

// GlobalBlockPage: one list for every device of the home. Per-device lists live in
// 设备 → 访问控制; this page and that one each say which is which.
export default function GlobalBlockPage() {
  const { data, error, reload } = useApi<GlobalBlock>('/global-block', 20000)
  const { data: devices } = useApi<Device[]>('/devices', 30000)
  const [params] = useSearchParams()
  const from = params.get('device')?.toLowerCase() ?? ''
  const [form, setForm] = useState<Form | null>(null)
  const [loaded, setLoaded] = useState('')
  const [typed, setTyped] = useState('')

  // take the server's list unless the user is editing
  const rev = data ? JSON.stringify(pick(data)) : ''
  if (data && rev !== loaded && (!form || JSON.stringify(form) === loaded)) {
    setLoaded(rev)
    setForm(pick(data))
  }
  const pendingTyped = customTarget(typed)
  const dirty = !!form && (JSON.stringify(form) !== loaded || !!pendingTyped)
  const set = <K extends keyof Form>(k: K, v: Form[K]) => setForm((f) => (f ? { ...f, [k]: v } : f))

  const save = async (): Promise<boolean> => {
    if (!form) return true
    const next = pendingTyped && !form.targets.includes(pendingTyped) ? { ...form, targets: [...form.targets, pendingTyped] } : form
    try {
      if (await runAction('global.block.save', next)) { setLoaded(''); setForm(null) }
      setTyped('')
      reload()
      return true
    } catch (e) { toast.error((e as Error).message); return false }
  }
  const { bar } = useUnsaved({
    dirty: dirty && !!data?.editable, save, reset: () => { setTyped(''); if (data) setForm(pick(data)) },
    note: pendingTyped ? `「${pendingTyped.split(':')[1]}」还没点「添加」，保存时会一并加入` : '对全家生效。名单变了会重启一次 DNS，约 1 秒解析不了域名',
  })

  if (error) return <><PageHeader title="全家拦截" /><ErrorBox>{error}</ErrorBox></>
  if (!data || !form) return <><PageHeader title="全家拦截" /><Empty>加载中…</Empty></>

  const editable = data.editable
  const st = data.status
  const byMAC = (m: string) => devices?.find((d) => d.mac.toLowerCase() === m.toLowerCase())
  const label = (m: string) => devName(byMAC(m)) || m
  const targets: ForwardTarget[] = (devices ?? []).map((d) => ({ ip: d.ip, mac: d.mac.toLowerCase(), name: devName(d), online: d.online, type: d.type, vendor: d.vendor }))
  const fromDev = from ? byMAC(from) : undefined
  const fromExempt = !!from && form.exempt.includes(from)

  // devices not asking the router, plus those already sent to it (they no longer show as bypassing)
  const offenders = st?.offenders ?? []
  const bypassRows = [
    ...offenders.map((o) => ({ mac: (o.mac || '').toLowerCase(), ip: o.ip, dns: o.dns, port: o.port, seen: o.seen })),
    ...form.force_dns.filter((m) => !offenders.some((o) => o.mac.toLowerCase() === m)).map((m) => ({ mac: m, ip: byMAC(m)?.ip ?? '', dns: '', port: 0, seen: 0 })),
  ].filter((r) => r.mac)
  const forced = (m: string) => form.force_dns.includes(m)
  const setForced = (m: string, on: boolean) => set('force_dns', on ? [...new Set([...form.force_dns, m])] : form.force_dns.filter((x) => x !== m))
  const unforced = bypassRows.filter((r) => !forced(r.mac) && r.dns)

  return (
    <>
      <PageHeader title="全家拦截" desc="这里的网站，家里所有设备都打不开（例外设备除外）。拦截在路由器的 DNS 上完成，不会误伤和它们共用 CDN 的其他网站。" />
      <div className="grid gap-4">
        <div className="flex items-start gap-3 rounded-xl border bg-accent/50 px-4 py-3 text-sm">
          <Info className="mt-0.5 size-4 shrink-0 text-primary" />
          <div>
            <div><b>全家</b>：在这一页设置，家里所有设备一起生效。</div>
            <div><b>只管某一台设备</b>：到「设备」里点开那台设备 →「访问控制」→「这台设备的访问名单」。</div>
          </div>
        </div>

        {from && (
          <div className="flex flex-wrap items-center gap-3 rounded-xl border px-4 py-3 text-sm">
            <Smartphone className="size-4 text-muted-foreground" />
            <span className="flex-1">从 <b>{label(from)}</b> 的访问控制过来。{data.exempt.includes(from) ? '它已经是例外，不受全家拦截影响。' : fromExempt ? '已设为例外，保存后生效。' : '全家拦截也会拦它；要让它照常访问，可以设为例外。'}</span>
            {editable && !fromExempt && <Button size="sm" variant="outline" onClick={() => set('exempt', [...form.exempt, from])}>把它设为例外</Button>}
            <Button size="sm" variant="ghost" render={<Link to={`/devices/${fromDev?.mac ?? from}?tab=control`} />}>回到这台设备</Button>
          </div>
        )}

        {!editable && (
          <div className="rounded-xl border border-dashed px-4 py-3 text-sm text-muted-foreground">
            全家拦截会影响家里所有设备，需要同时有「访问控制」和「网络设置」权限才能修改。你现在只能查看。
          </div>
        )}
        {st?.error && <ErrorBox>{st.error}</ErrorBox>}
        {st?.active && st.bypass_wanted && !st.bypass_up && (
          <div className="flex items-start gap-2 rounded-xl border border-warning/40 bg-warning/10 px-4 py-3 text-sm">
            <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning" />
            <span>给例外设备用的 DNS 入口暂时没在运行，路由器会自动重试。在这期间例外设备也会被拦，但不会断网。</span>
          </div>
        )}

        <fieldset disabled={!editable} className="grid gap-4">
          <div className={cn('flex flex-wrap items-center gap-4 rounded-xl border p-4', st?.active ? 'border-destructive/30 bg-destructive/5' : 'bg-card')}>
            <div className={cn('grid size-10 place-items-center rounded-full', st?.active ? 'bg-destructive/15 text-destructive' : 'bg-muted text-muted-foreground')}><House className="size-5" /></div>
            <div className="min-w-0 flex-1">
              <div className="font-medium">{st?.active ? `正在拦截：${st.domains} 个域名${st.cidrs ? `、${st.cidrs} 个 IP 段` : ''}` : form.enabled ? '名单是空的，暂未拦截' : '已暂停（名单保留）'}</div>
              <div className="text-xs text-muted-foreground">关掉开关可以暂时停用全家拦截，名单和例外都会保留。</div>
            </div>
            <Switch checked={form.enabled} onCheckedChange={(c) => set('enabled', !!c)} aria-label="启用全家拦截" />
          </div>

          <Section title="全家拦截名单" desc="家里所有设备都打不开这些网站。按服务添加会带上它的一整组域名。">
            <div className="grid gap-4 p-4">
              <TargetPicker targets={form.targets} onChange={(t) => set('targets', t)} tone="block" typed={typed} setTyped={setTyped} />
              {(data.expanded?.domains?.length ?? 0) > 0 && (
                <details className="text-xs text-muted-foreground">
                  <summary className="cursor-pointer">实际拦截的 {data.expanded!.domains!.length} 个域名（已保存的名单）</summary>
                  <div className="mt-2 max-h-40 overflow-y-auto font-mono leading-relaxed">{data.expanded!.domains!.join('  ')}</div>
                </details>
              )}
            </div>
          </Section>

          <Section title="例外设备" desc="这些设备不受全家拦截影响；它们自己的访问名单、断网和定时照常生效。">
            <div className="grid gap-3 p-4 lg:grid-cols-2">
              <div className="flex flex-wrap content-start gap-1.5">
                {form.exempt.map((m) => (
                  <span key={m} className="inline-flex items-center gap-1 rounded-full bg-success/12 py-0.5 pl-2.5 pr-1 text-xs text-success">
                    <Link className="hover:underline" to={`/devices/${byMAC(m)?.mac ?? m}?tab=control`}>{label(m)}</Link>
                    <button type="button" className="rounded-full p-0.5 hover:bg-black/10" aria-label={`取消 ${label(m)} 的例外`} onClick={() => set('exempt', form.exempt.filter((x) => x !== m))}><X className="size-3" /></button>
                  </span>
                ))}
                {!form.exempt.length && <span className="text-sm text-muted-foreground">没有例外，全家都拦</span>}
              </div>
              <DevicePicker devices={targets} value={form.exempt} onChange={(v) => set('exempt', [...new Set(v.map((x) => x.toLowerCase()))])} />
            </div>
          </Section>

          <Section title="没走路由器 DNS 的设备" desc="有的设备自己设了 DNS（例如 1.1.1.1、加速或解锁用的 DNS），全家拦截对它们可能无效。勾选后，它们的 DNS 请求会转给路由器。">
            <div className="grid gap-3 p-4">
              {bypassRows.length > 0 ? (
                <div className="divide-y rounded-lg border">
                  {bypassRows.map((r) => (
                    <label key={r.mac} className="flex cursor-pointer flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2 text-sm hover:bg-muted/40">
                      <Checkbox checked={forced(r.mac)} onCheckedChange={(c) => setForced(r.mac, !!c)} />
                      <span className="min-w-0 flex-1">
                        <span className="font-medium">{label(r.mac)}</span>
                        <span className="ml-2 font-mono text-xs text-muted-foreground">{r.ip}</span>
                      </span>
                      {r.dns
                        ? <span className="text-xs text-muted-foreground">在用 <span className="font-mono">{r.dns}</span>{r.port === 853 ? '（加密 DNS / DoT）' : ''} · {ago(r.seen)}</span>
                        : <span className="text-xs text-muted-foreground">已转给路由器</span>}
                      {r.dns && !forced(r.mac) && <Pill tone="amber">全家拦截对它可能无效</Pill>}
                      {forced(r.mac) && <Pill tone="green"><ShieldCheck className="size-3" />走路由器 DNS</Pill>}
                    </label>
                  ))}
                </div>
              ) : <p className="text-sm text-muted-foreground">最近一小时没有发现绕开路由器 DNS 的设备。</p>}
              {unforced.length > 1 && editable && (
                <div><Button size="sm" variant="outline" onClick={() => set('force_dns', [...new Set([...form.force_dns, ...unforced.map((r) => r.mac)])])}>全部转给路由器（{unforced.length} 台）</Button></div>
              )}
              <p className="text-xs text-muted-foreground">
                转给路由器后：它原来设的 DNS（例如加速或解锁 DNS）就不起作用了；DoT（853 端口）会被挡住；安卓「私人 DNS」设成指定服务器的手机会解析不了域名，需要改回「自动」。只在全家拦截开启时生效。
              </p>
              <p className="text-xs text-muted-foreground">
                全家拦截开启时，路由器还会让 Firefox 的「自动加密 DNS」和苹果设备的「iCloud 专用代理」在家里暂停（离开家自动恢复，例外设备不受影响），否则它们会绕过拦截。其他自带加密 DNS 的应用仍可能绕过。
              </p>
            </div>
          </Section>
        </fieldset>
      </div>
      {bar}
    </>
  )
}
