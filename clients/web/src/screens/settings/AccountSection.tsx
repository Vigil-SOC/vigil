import TokensCard from './TokensCard'
import type { SectionProps } from './types'

/** A hidden-identity person's own account: the one page open to them (#6993). */
export default function AccountSection({ notify }: SectionProps) {
  return (
    <>
      <p className="text-sm text-tx-2 mb-4 max-w-[72ch]">
        Your role hides identities: it doesn’t hold entities.clear, so Vigil refuses each page that would show real
        users, hosts or addresses until that page hides them. Your own account stays open. Your password, two-step
        sign-in and sign-ins are in the account menu at the top right, and your API tokens are below.
      </p>
      <TokensCard notify={notify} canManage={false} />
    </>
  )
}
