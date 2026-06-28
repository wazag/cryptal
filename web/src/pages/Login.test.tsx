import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import Login from './Login';

vi.mock('../auth', () => ({ useToken: () => ({ setToken: vi.fn() }) }));

afterEach(() => vi.restoreAllMocks());

describe('Login', () => {
  it('shows the resume hint with the return path on a deep route', () => {
    render(
      <MemoryRouter initialEntries={['/admin/members']}>
        <Login />
      </MemoryRouter>,
    );
    expect(screen.getByText(/Session ended/i)).toBeInTheDocument();
    expect(screen.getByText('/admin/members')).toBeInTheDocument();
  });

  it('does NOT show the resume hint at the root route', () => {
    render(
      <MemoryRouter initialEntries={['/']}>
        <Login />
      </MemoryRouter>,
    );
    expect(screen.queryByText(/Session ended/i)).not.toBeInTheDocument();
  });
});
