import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { DangerApproveButton, DestructiveConfirm, isDestructiveConfirmed } from '@/components/detail/DestructiveConfirm';

// The type-to-confirm box and the danger Approve are separate now (the button
// lives in the panel's fixed footer); this harness wires them like the panel.
function Harness({ toolName = 'delete_bucket', onApprove = () => {} }: { toolName?: string; onApprove?: () => void }) {
  const [typed, setTyped] = useState('');
  return (
    <>
      <DestructiveConfirm toolName={toolName} value={typed} onChange={setTyped} />
      <DangerApproveButton onClick={onApprove} disabled={!isDestructiveConfirmed(toolName, typed)}>Approve</DangerApproveButton>
    </>
  );
}

describe('DestructiveConfirm', () => {
  it('isDestructiveConfirmed needs the exact tool name', () => {
    expect(isDestructiveConfirmed('delete_bucket', 'delete_bucket')).toBe(true);
    expect(isDestructiveConfirmed('delete_bucket', 'delete')).toBe(false);
    expect(isDestructiveConfirmed('delete_bucket', 'Delete_Bucket')).toBe(false);
    expect(isDestructiveConfirmed('delete_bucket', ' delete_bucket')).toBe(false);
    expect(isDestructiveConfirmed('delete_bucket', '')).toBe(false);
  });

  it('Approve is disabled by default', () => {
    render(<Harness />);
    expect(screen.getByRole('button', { name: /approve/i })).toBeDisabled();
  });

  it('Approve stays disabled with partial match', async () => {
    const user = userEvent.setup();
    render(<Harness />);
    await user.type(screen.getByLabelText(/type the tool name/i), 'delete');
    expect(screen.getByRole('button', { name: /approve/i })).toBeDisabled();
  });

  it('Approve enabled on exact match, re-disabled when cleared', async () => {
    const user = userEvent.setup();
    render(<Harness />);
    const input = screen.getByLabelText(/type the tool name/i);
    await user.type(input, 'delete_bucket');
    expect(screen.getByRole('button', { name: /approve/i })).not.toBeDisabled();
    await user.clear(input);
    expect(screen.getByRole('button', { name: /approve/i })).toBeDisabled();
  });

  it('Approve calls through once confirmed', async () => {
    const user = userEvent.setup();
    const onApprove = vi.fn();
    render(<Harness onApprove={onApprove} />);
    await user.type(screen.getByLabelText(/type the tool name/i), 'delete_bucket');
    await user.click(screen.getByRole('button', { name: /approve/i }));
    expect(onApprove).toHaveBeenCalledTimes(1);
  });

  it('Approve uses the danger button with a warning icon, and keeps its label', () => {
    render(<Harness />);
    const approve = screen.getByRole('button', { name: 'Approve' });
    expect(approve).toHaveAttribute('data-variant', 'danger');
    expect(approve.className).toContain('bg-danger');
    expect(approve.className).not.toContain('shadow-glow');
    const icon = approve.querySelector('svg[data-icon="warning"]');
    expect(icon).not.toBeNull();
    expect(icon).toHaveAttribute('aria-hidden', 'true');
  });
});
