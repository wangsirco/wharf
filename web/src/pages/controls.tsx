import { Link, useNavigate } from 'react-router-dom'
import { toast } from 'sonner'
import { useApi } from '@/lib/hooks'
import { runAction } from '@/lib/actions'
import { ChevronRight, House } from 'lucide-react'
import type { Device, DevicePolicy, GlobalBlock } from '@/lib/types'
import { PageHeader } from '@/components/layout'
import { Empty, ErrorBox, Pill, Section } from '@/components/common'
import { policyLabel } from '@/components/policy'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

export default function Controls() {
  const { data, error, reload } = useApi<DevicePolicy[]>('/policies', 20000)
  const { data: devices } = useApi<Device[]>('/devices')
  const { data: global } = useApi<GlobalBlock>('/global-block', 30000)
  const navigate = useNavigate()
  const nameOf = (p: DevicePolicy) => devices?.find((d) => d.mac === p.mac)?.name || p.name || p.mac // the device's name now; the rule keeps the one from when it was made
  const toggle = async (p: DevicePolicy, on: boolean) => {
    try { await runAction('device.policy.save', { ...p, block: on }) } catch (e) { toast.error((e as Error).message) } finally { reload() }
  }
  return (
    <>
      <PageHeader title="设备管控" desc="断网、黑白名单、定时断网、禁止访问路由器端口。只管某一台设备：在「设备」里点开它 →「访问控制」；全家一起管：用下面的「全家拦截」。" />
      {error && <div className="mb-4"><ErrorBox>{error}</ErrorBox></div>}
      <Link to="/controls/global" className="mb-4 flex items-center gap-4 rounded-xl border bg-card p-4 hover:bg-muted/40">
        <div className={global?.status?.active ? 'grid size-10 place-items-center rounded-full bg-destructive/15 text-destructive' : 'grid size-10 place-items-center rounded-full bg-muted text-muted-foreground'}><House className="size-5" /></div>
        <div className="min-w-0 flex-1">
          <div className="font-medium">全家拦截</div>
          <div className="text-xs text-muted-foreground">
            {global?.status?.active
              ? `正在拦截 ${global.targets.length} 项，家里所有设备都打不开${global.exempt.length ? `（${global.exempt.length} 台例外）` : ''}`
              : global?.targets.length ? '已暂停，名单保留' : '让家里所有设备都打不开某些网站，例如某个游戏平台；可以设例外设备'}
          </div>
        </div>
        <ChevronRight className="size-4 text-muted-foreground" />
      </Link>
      <Section title="单独管控的设备" desc="这些规则只对各自的设备生效">
        <Table cards>
          <TableHeader><TableRow>
            <TableHead className="pl-4">设备</TableHead><TableHead>状态</TableHead><TableHead>名单</TableHead><TableHead>定时</TableHead>
            <TableHead>设置者</TableHead><TableHead className="pr-4 text-right">断网</TableHead>
          </TableRow></TableHeader>
          <TableBody>
            {data?.map((p) => (
              <TableRow key={p.mac} className="cursor-pointer" onClick={() => navigate(`/devices/${p.mac}?tab=control`)}>
                <TableCell className="pl-4"><div className="font-medium">{nameOf(p)}</div><div className="font-mono text-xs text-muted-foreground">{p.mac}</div></TableCell>
                <TableCell><Pill tone={p.status?.blocked ? 'red' : 'green'}>{policyLabel(p)}</Pill></TableCell>
                <TableCell className="text-muted-foreground">{p.mode === 'none' ? '—' : `${p.mode === 'blacklist' ? '黑名单' : '白名单'} ${p.targets.length} 项`}</TableCell>
                <TableCell className="text-muted-foreground">{p.schedules.length ? p.schedules.map((s) => `${s.start}–${s.end}`).join('、') : '—'}</TableCell>
                <TableCell className="text-muted-foreground">{p.owner_name || '超级管理员'}</TableCell>
                <TableCell className="pr-4 text-right" onClick={(e) => e.stopPropagation()}>
                  <Switch checked={p.block} disabled={!p.editable} onCheckedChange={(c) => toggle(p, !!c)} />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {data && !data.length && <Empty>还没有设备被管控</Empty>}
      </Section>
    </>
  )
}
