import { cleanup, render, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'

const reload = vi.fn(async () => {})
vi.mock('../lib/auth', () => ({ useAuth: () => ({ reload }) }))

const { session } = await import('../lib/api')
const { default: LoginSso } = await import('../pages/LoginSso')

function open(hash: string) {
  window.history.replaceState(null, '', `/login/sso${hash}`)
  return render(
    <MemoryRouter initialEntries={['/login/sso']}>
      <Routes>
        <Route path="/login/sso" element={<LoginSso />} />
        <Route path="/soc" element={<div>soc page</div>} />
        <Route path="/" element={<div>overview page</div>} />
      </Routes>
    </MemoryRouter>,
  )
}

afterEach(() => { cleanup(); session.set(null); reload.mockClear() })

describe('single sign-on return page', () => {
  it('stores the session, clears the tokens from the address bar and opens the requested page', async () => {
    const view = open('#access_token=A1&refresh_token=R1&next=%2Fsoc')
    await waitFor(() => expect(view.getByText('soc page')).toBeTruthy())
    expect(session.get()).toEqual({ access: 'A1', refresh: 'R1' })
    expect(window.location.hash).toBe('')
    expect(reload).toHaveBeenCalled()
  })

  it('never follows a path to another site', async () => {
    const view = open('#access_token=A1&refresh_token=R1&next=%2F%2Fevil.example')
    await waitFor(() => expect(view.getByText('overview page')).toBeTruthy())
  })

  it('reports an incomplete response', async () => {
    const view = open('#access_token=A1')
    await waitFor(() => expect(view.getByText(/incomplete/)).toBeTruthy())
    expect(session.get()).toBeNull()
  })
})
