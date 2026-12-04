import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { fillDays, SevDonut } from '../components/charts'
import { Demo, Sev, Status } from '../components/ui'

afterEach(cleanup)

describe('fillDays', () => {
  it('adds missing days with zero values over at least a week', () => {
    const out = fillDays([{ day: '2026-03-10', alerts: 4 }, { day: '2026-03-07', alerts: 2 }], 'day', ['alerts'])
    expect(out.map((d) => d.day)).toEqual(['2026-03-04', '2026-03-05', '2026-03-06', '2026-03-07', '2026-03-08', '2026-03-09', '2026-03-10'])
    expect(out.map((d) => d.alerts)).toEqual([0, 0, 0, 2, 0, 0, 4])
  })

  it('crosses month ends', () => {
    const out = fillDays([{ d: '2026-02-27', n: 1 }, { d: '2026-03-02', n: 1 }], 'd', ['n'], 1)
    expect(out.map((x) => x.d)).toEqual(['2026-02-27', '2026-02-28', '2026-03-01', '2026-03-02'])
  })

  it('leaves non-date series alone', () => {
    const data = [{ day: '03-10', alerts: 1 }]
    expect(fillDays(data, 'day', ['alerts'])).toBe(data)
    expect(fillDays([], 'day', ['alerts'])).toEqual([])
  })
})

describe('chips', () => {
  it('Status replaces underscores', () => {
    render(<Status s="in_progress" />)
    expect(screen.getByText('in progress').className).toContain('chip')
  })

  it('Sev defaults to info', () => {
    render(<Sev s={null} />)
    expect(screen.getByText('info')).toBeTruthy()
  })

  it('Demo is shown only for demonstration data', () => {
    const { container, rerender } = render(<Demo on={false} />)
    expect(container.textContent).toBe('')
    rerender(<Demo on />)
    expect(screen.getByText('DEMO').getAttribute('title')).toMatch(/not real activity/)
  })
})

describe('SevDonut', () => {
  it('lists severities in severity order and skips empty ones', () => {
    const { container } = render(<SevDonut counts={{ low: 3, critical: 1, info: 0, medium: 2, high: 5 }} />)
    const rows = [...container.querySelectorAll('li')].map((li) => li.textContent)
    expect(rows).toEqual(['critical1', 'high5', 'medium2', 'low3'])
    expect(container.textContent).toContain('11')
  })
})
