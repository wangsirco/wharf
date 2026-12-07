import { useState } from 'react'
import { toast } from 'sonner'
import { post, setCsrf } from '@/lib/api'
import { refreshBrand } from '@/lib/brand'
import { Field } from '@/components/common'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'

// PasswordChange: change one's own password. This browser stays signed in; every other
// sign-in of the account ends.
export function PasswordChange({ initial, onDone, compact }: { initial?: boolean; onDone?: () => void; compact?: boolean }) {
  const [f, setF] = useState({ old: '', new: '', confirm: '' })
  const [busy, setBusy] = useState(false)
  const mismatch = !!f.confirm && f.new !== f.confirm
  const same = !!f.new && f.new === f.old
  const save = async () => {
    if (f.new !== f.confirm) return toast.error('两次输入的新密码不一致')
    setBusy(true)
    try {
      const r = await post<{ csrf?: string; relogin?: boolean }>('/me/password', { old: f.old, new: f.new })
      if (r.csrf) setCsrf(r.csrf)
      setF({ old: '', new: '', confirm: '' })
      refreshBrand()
      if (r.relogin) { toast.success('密码已修改，请用新密码重新登录'); setTimeout(() => location.assign('/login'), 800); return }
      toast.success('密码已修改。这台设备保持登录，其他设备上的登录已退出。')
      onDone?.()
    } catch (e) { toast.error((e as Error).message) } finally { setBusy(false) }
  }
  return (
    <div className={compact ? 'grid gap-3' : 'grid gap-4'}>
      <Field label={initial ? '初始密码' : '当前密码'} hint={initial ? '就是刚才登录用的那个' : undefined}>
        <Input type="password" autoComplete="current-password" value={f.old} onChange={(e) => setF({ ...f, old: e.target.value })} />
      </Field>
      <Field label="新密码" hint={same ? '和当前密码一样，换一个吧' : '至少 8 位'}>
        <Input type="password" autoComplete="new-password" value={f.new} onChange={(e) => setF({ ...f, new: e.target.value })} />
      </Field>
      <Field label="再输一次新密码" hint={mismatch ? '两次输入不一致' : undefined}>
        <Input type="password" autoComplete="new-password" value={f.confirm} onChange={(e) => setF({ ...f, confirm: e.target.value })}
          onKeyDown={(e) => { if (e.key === 'Enter' && !busy && f.old && f.new.length >= 8 && !mismatch && !same) save() }} />
      </Field>
      <div><Button disabled={busy || !f.old || f.new.length < 8 || f.new !== f.confirm || same} onClick={save}>{busy ? '正在修改…' : '修改密码'}</Button></div>
    </div>
  )
}
