import { cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'

const auth = vi.hoisted(() => ({ value: { me: null as any, loading: false } }))
vi.mock('../lib/auth', () => ({ useAuth: () => auth.value }))
vi.mock('../components/Layout', () => ({ default: () => <div>console layout</div> }))

const { Guard } = await import('../App')

function at(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/login" element={<div>login page</div>} />
        <Route path="/change-password" element={<div>change password page</div>} />
        <Route element={<Guard />}><Route path="/soc" element={<div>soc</div>} /></Route>
      </Routes>
    </MemoryRouter>,
  )
}

afterEach(cleanup)

describe('route guard', () => {
  it('sends anonymous visitors to the login page', () => {
    auth.value = { me: null, loading: false }
    at('/soc')
    expect(screen.getByText('login page')).toBeTruthy()
  })

  it('holds a user with a pending password change on the change form', () => {
    auth.value = { me: { username: 'a', permissions: [], must_change_password: true }, loading: false }
    at('/soc')
    expect(screen.getByText('change password page')).toBeTruthy()
  })

  it('opens the console otherwise', () => {
    auth.value = { me: { username: 'a', permissions: [], must_change_password: false }, loading: false }
    at('/soc')
    expect(screen.getByText('console layout')).toBeTruthy()
  })
})
