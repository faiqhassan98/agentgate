import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { DestructiveConfirm } from '@/components/detail/DestructiveConfirm';

describe('DestructiveConfirm', () => {
  const mockApprove = vi.fn();
  const mockReject = vi.fn();

  beforeEach(() => {
    mockApprove.mockClear();
    mockReject.mockClear();
  });

  it('Approve button is disabled by default', () => {
    render(
      <DestructiveConfirm
        toolName="delete_bucket"
        bindingHash="abc"
        onApprove={mockApprove}
        onReject={mockReject}
        disabled={false}
      />
    );
    expect(screen.getByRole('button', { name: /approve/i })).toBeDisabled();
  });

  it('Approve stays disabled with partial match', async () => {
    const user = userEvent.setup();
    render(
      <DestructiveConfirm
        toolName="delete_bucket"
        bindingHash="abc"
        onApprove={mockApprove}
        onReject={mockReject}
        disabled={false}
      />
    );
    await user.type(screen.getByLabelText(/type the tool name/i), 'delete');
    expect(screen.getByRole('button', { name: /approve/i })).toBeDisabled();
  });

  it('Approve enabled on exact match', async () => {
    const user = userEvent.setup();
    render(
      <DestructiveConfirm
        toolName="delete_bucket"
        bindingHash="abc"
        onApprove={mockApprove}
        onReject={mockReject}
        disabled={false}
      />
    );
    await user.type(screen.getByLabelText(/type the tool name/i), 'delete_bucket');
    expect(screen.getByRole('button', { name: /approve/i })).not.toBeDisabled();
  });

  it('Approve re-disables if input is cleared', async () => {
    const user = userEvent.setup();
    render(
      <DestructiveConfirm
        toolName="delete_bucket"
        bindingHash="abc"
        onApprove={mockApprove}
        onReject={mockReject}
        disabled={false}
      />
    );
    const input = screen.getByLabelText(/type the tool name/i);
    await user.type(input, 'delete_bucket');
    expect(screen.getByRole('button', { name: /approve/i })).not.toBeDisabled();
    await user.clear(input);
    expect(screen.getByRole('button', { name: /approve/i })).toBeDisabled();
  });

  it('calls onApprove with binding hash when confirmed and clicked', async () => {
    const user = userEvent.setup();
    render(
      <DestructiveConfirm
        toolName="delete_bucket"
        bindingHash="myhash"
        onApprove={mockApprove}
        onReject={mockReject}
        disabled={false}
      />
    );
    await user.type(screen.getByLabelText(/type the tool name/i), 'delete_bucket');
    await user.click(screen.getByRole('button', { name: /approve/i }));
    expect(mockApprove).toHaveBeenCalledWith('myhash');
  });

  it('calls onReject with the trimmed typed note', async () => {
    const user = userEvent.setup();
    render(
      <DestructiveConfirm
        toolName="delete_bucket"
        bindingHash="abc"
        onApprove={mockApprove}
        onReject={mockReject}
        disabled={false}
      />
    );
    await user.type(screen.getByLabelText(/rejection note/i), '  wrong bucket  ');
    await user.click(screen.getByRole('button', { name: /reject/i }));
    expect(mockReject).toHaveBeenCalledWith('wrong bucket');
  });

  it('calls onReject with an empty string when no note is typed', async () => {
    const user = userEvent.setup();
    render(
      <DestructiveConfirm
        toolName="delete_bucket"
        bindingHash="abc"
        onApprove={mockApprove}
        onReject={mockReject}
        disabled={false}
      />
    );
    await user.click(screen.getByRole('button', { name: /reject/i }));
    expect(mockReject).toHaveBeenCalledWith('');
  });

  it('caps the rejection note at 500 characters', () => {
    render(
      <DestructiveConfirm
        toolName="delete_bucket"
        bindingHash="abc"
        onApprove={mockApprove}
        onReject={mockReject}
        disabled={false}
      />
    );
    expect(screen.getByLabelText(/rejection note/i)).toHaveAttribute('maxLength', '500');
  });

  it('Approve uses the danger button with a warning icon, and keeps its label', async () => {
    const user = userEvent.setup();
    render(
      <DestructiveConfirm
        toolName="delete_bucket"
        bindingHash="abc"
        onApprove={mockApprove}
        onReject={mockReject}
        disabled={false}
      />
    );
    const approve = screen.getByRole('button', { name: 'Approve' });
    expect(approve).toHaveAttribute('data-variant', 'danger');
    expect(approve.className).toContain('bg-danger');
    expect(approve.className).not.toContain('shadow-glow');
    const icon = approve.querySelector('svg[data-icon="warning"]');
    expect(icon).not.toBeNull();
    expect(icon).toHaveAttribute('aria-hidden', 'true');
    // Type-to-confirm still gates it.
    expect(approve).toBeDisabled();
    await user.type(screen.getByLabelText(/type the tool name/i), 'delete_bucket');
    expect(approve).not.toBeDisabled();
    // Reject stays a plain secondary button.
    expect(screen.getByRole('button', { name: /reject/i })).toHaveAttribute('data-variant', 'secondary');
  });
});
