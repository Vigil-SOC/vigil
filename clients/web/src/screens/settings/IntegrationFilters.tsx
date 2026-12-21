import { Icon } from '../../shared/icons'
import { FilterChip } from '../../shared/FilterChip'
import { Select, TextInput } from '../../shared/ui'
import { STATUS_DOTS, STATUS_LABELS, STATUS_ORDER, type IntegrationFiltersValue } from './integrationFilter'
import type { TileState } from './integrationHealth'

/** Search, Category and (management only) Status. The tracks are the same in both views, so search keeps its width. */
export function IntegrationFilterBar({
  value,
  onChange,
  categories,
  statusCounts,
}: {
  value: IntegrationFiltersValue
  onChange: (next: IntegrationFiltersValue) => void
  categories: string[]
  /** present on management: shows the Status filter with each state's count */
  statusCounts?: Record<TileState, number>
}) {
  const set = (patch: Partial<IntegrationFiltersValue>) => onChange({ ...value, ...patch })
  return (
    <div className="int-filterbar">
      <div className="int-filters" role="group" aria-label="Filter integrations">
        <div className="search">
          <Icon name="search" size={15} />
          <TextInput
            aria-label="Search integrations"
            placeholder="Search integrations…"
            value={value.search}
            onChange={(e) => set({ search: e.target.value })}
          />
        </div>
        <Select
          name="Category"
          value={value.category}
          options={[{ value: '', label: 'All' }, ...categories.map((c) => ({ value: c, label: c }))]}
          onSelect={(category) => set({ category })}
        />
        {statusCounts ? (
          <Select
            name="Status"
            value={value.status}
            options={[
              { value: '', label: 'All' },
              ...STATUS_ORDER.map((s) => ({ value: s, label: STATUS_LABELS[s], dot: STATUS_DOTS[s], count: statusCounts[s] })),
            ]}
            onSelect={(status) => set({ status: status as IntegrationFiltersValue['status'] })}
          />
        ) : (
          // the catalog keeps the Status track empty, so search is as wide as on management
          <span aria-hidden="true" />
        )}
      </div>
      {(value.category || value.status) && (
        <div className="int-applied" role="group" aria-label="Applied filters">
          {value.category && (
            <FilterChip
              list
              active
              label={`Category: ${value.category}`}
              count={<Icon name="close" size={11} />}
              title="Remove this filter"
              onClick={() => set({ category: '' })}
            />
          )}
          {value.status && (
            <FilterChip
              list
              active
              label={`Status: ${STATUS_LABELS[value.status]}`}
              count={<Icon name="close" size={11} />}
              title="Remove this filter"
              onClick={() => set({ status: '' })}
            />
          )}
        </div>
      )}
    </div>
  )
}
