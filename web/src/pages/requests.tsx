import { useAuth } from '@/lib/auth'
import { useApi } from '@/lib/hooks'
import type { Approval } from '@/lib/types'
import { PageHeader } from '@/components/layout'
import { Section } from '@/components/common'
import { ApprovalList } from './approvals'

export default function Requests() {
  const { data } = useApi<Approval[]>('/my/approvals', 15000)
  const { isSuper } = useAuth()
  return (
    <>
      <PageHeader title="我的申请" desc={isSuper ? '你是超级管理员，自己的操作不需要申请。其他管理员的申请在「审批」里处理。' : '有些操作（比如对所有人开放端口）要超级管理员确认后才执行，你提交的申请和结果都在这里。'} />
      <Section title="申请记录"><ApprovalList items={data ?? []} /></Section>
    </>
  )
}
