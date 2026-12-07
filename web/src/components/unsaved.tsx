import { createContext, useCallback, useContext, useEffect, useId, useRef, useState, type ReactNode } from 'react'
import { useBlocker } from 'react-router-dom'
import { CircleDot, Loader2, RotateCcw } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'

// Unsaved changes, panel-wide. A form registers with useUnsaved: while it has changes
// a bar floats at the bottom of the screen (always in view, unlike a button at the end
// of a long page), and leaving — a link, back / forward, a tab switch that goes through
// useGuard, closing the browser tab — first asks: save and leave, keep editing, or
// leave without saving.

type Entry = { dirty: boolean; save: () => Promise<boolean>; reset: () => void }
type Ctx = { set: (id: string, e: Entry | null) => void; guard: (go: () => void) => void }

const UnsavedCtx = createContext<Ctx | null>(null)

export function UnsavedProvider({ children }: { children: ReactNode }) {
  const entries = useRef(new Map<string, Entry>())
  const dirtyNow = () => [...entries.current.values()].some((e) => e.dirty)
  const blocker = useBlocker(({ currentLocation, nextLocation }) => dirtyNow() && currentLocation.pathname !== nextLocation.pathname)
  const [pending, setPending] = useState<(() => void) | null>(null)
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    const warn = (e: BeforeUnloadEvent) => { if (dirtyNow()) { e.preventDefault(); e.returnValue = '' } }
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [])

  const set = useCallback((id: string, e: Entry | null) => { if (e) entries.current.set(id, e); else entries.current.delete(id) }, [])
  const guard = useCallback((go: () => void) => { if (dirtyNow()) setPending(() => go); else go() }, [])

  const open = blocker.state === 'blocked' || !!pending
  const proceed = () => {
    if (blocker.state === 'blocked') blocker.proceed()
    pending?.()
    setPending(null)
  }
  const stay = () => {
    if (blocker.state === 'blocked') blocker.reset()
    setPending(null)
  }
  const saveAndGo = async () => {
    setSaving(true)
    try {
      for (const e of [...entries.current.values()].filter((x) => x.dirty)) {
        if (!(await e.save())) { stay(); return } // the form shows its own error
      }
      proceed()
    } finally { setSaving(false) }
  }
  const discard = () => {
    for (const e of entries.current.values()) if (e.dirty) e.reset()
    proceed()
  }

  return (
    <UnsavedCtx.Provider value={{ set, guard }}>
      {children}
      <Dialog open={open} onOpenChange={(o) => { if (!o && !saving) stay() }}>
        <DialogContent showCloseButton={false}>
          <DialogHeader>
            <DialogTitle>有修改还没保存</DialogTitle>
            <DialogDescription>这一页改过的内容还没生效。现在离开的话，要先保存吗？</DialogDescription>
          </DialogHeader>
          <DialogFooter className="gap-2 sm:justify-between">
            <Button variant="ghost" className="text-destructive" disabled={saving} onClick={discard}>不保存，直接离开</Button>
            <div className="flex flex-col-reverse gap-2 sm:flex-row">
              <Button variant="outline" disabled={saving} onClick={stay}>继续编辑</Button>
              <Button disabled={saving} onClick={saveAndGo}>{saving ? <><Loader2 className="animate-spin" />保存中…</> : '保存并离开'}</Button>
            </div>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </UnsavedCtx.Provider>
  )
}

// useGuard: run go() now, or after the user decided what to do with unsaved changes.
export function useGuard() {
  const ctx = useContext(UnsavedCtx)
  return ctx?.guard ?? ((go: () => void) => go())
}

// useUnsaved registers a form. save resolves true when it worked; reset drops the changes.
// It returns the floating bar, to be rendered by the form.
export function useUnsaved({ dirty, save, reset, count, note }: {
  dirty: boolean; save: () => Promise<boolean>; reset: () => void; count?: number; note?: ReactNode
}) {
  const ctx = useContext(UnsavedCtx)
  const id = useId()
  const [busy, setBusy] = useState(false)
  const run = async () => { setBusy(true); try { return await save() } finally { setBusy(false) } }
  const latest = useRef({ dirty, save: run, reset })
  latest.current = { dirty, save: run, reset }
  useEffect(() => {
    ctx?.set(id, { get dirty() { return latest.current.dirty }, save: () => latest.current.save(), reset: () => latest.current.reset() })
    return () => ctx?.set(id, null)
  }, [ctx, id])
  const bar = dirty ? <UnsavedBar busy={busy} count={count} note={note} onSave={() => { void run() }} onReset={reset} /> : null
  return { bar, busy }
}

export function UnsavedBar({ busy, count, note, onSave, onReset }: { busy?: boolean; count?: number; note?: ReactNode; onSave: () => void; onReset: () => void }) {
  return (
    <>
      <div aria-hidden className="h-28 md:h-20" />{/* room so the bar never hides the end of the page */}
      <div className="pointer-events-none fixed inset-x-0 bottom-[calc(4.5rem+env(safe-area-inset-bottom))] z-40 flex justify-center px-3 md:bottom-6 lg:pl-56">
        <div role="status" className="pointer-events-auto flex w-full max-w-xl flex-col gap-2 rounded-xl border border-primary/40 bg-background px-4 py-3 shadow-lg sm:flex-row sm:items-center sm:gap-3">
          <div className="flex min-w-0 flex-1 items-start gap-2.5">
            <CircleDot className="mt-0.5 size-4 shrink-0 text-primary" />
            <div className="min-w-0 text-sm">
              <div className="font-medium">有未保存的修改{count ? `（${count} 处）` : ''}</div>
              {note && <div className="text-xs text-muted-foreground">{note}</div>}
            </div>
          </div>
          <div className="flex shrink-0 justify-end gap-2">
            <Button variant="ghost" size="sm" disabled={busy} onClick={onReset}><RotateCcw />撤销修改</Button>
            <Button size="sm" disabled={busy} onClick={onSave}>{busy ? <><Loader2 className="animate-spin" />应用中…</> : '保存并生效'}</Button>
          </div>
        </div>
      </div>
    </>
  )
}
