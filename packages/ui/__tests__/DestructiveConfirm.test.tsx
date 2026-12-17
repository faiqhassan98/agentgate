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
});
