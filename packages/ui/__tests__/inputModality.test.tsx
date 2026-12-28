import { fireEvent, render } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { installInputModality, markKeyboardModality, modalityForKey, MODALITY_ATTR } from '@/lib/inputModality';
import { InputModality } from '@/components/layout/InputModality';

// Pointer use hides focus-visible rings (tailwind.config.ts); only navigation keys bring them back.

const root = document.documentElement;
const mode = () => root.getAttribute(MODALITY_ATTR);
const key = (init: KeyboardEventInit, target: EventTarget = document.body) => {
  target.dispatchEvent(new KeyboardEvent('keydown', { bubbles: true, cancelable: true, ...init }));
};

let uninstall: (() => void) | null = null;
beforeEach(() => { uninstall = installInputModality(); });
afterEach(() => {
  uninstall?.();
  uninstall = null;
  root.removeAttribute(MODALITY_ATTR);
  document.body.innerHTML = '';
});

describe('input modality: switching', () => {
  it('starts unset (styled as keyboard mode, rings as before)', () => {
    expect(mode()).toBeNull();
  });

  it.each(['mouse', 'touch', 'pen'])('a %s press switches to pointer mode', (pointerType) => {
    root.setAttribute(MODALITY_ATTR, 'keyboard');
    fireEvent.pointerDown(document.body, { pointerType, button: 0 });
    expect(mode()).toBe('pointer');
  });

  it.each(['Tab', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'Home', 'End', 'PageUp', 'PageDown', 'Enter', ' ', 'Escape'])(
    'the navigation key %j switches to keyboard mode',
    (k) => {
      root.setAttribute(MODALITY_ATTR, 'pointer');
      key({ key: k });
      expect(mode()).toBe('keyboard');
    },
  );

  it('Shift+Tab switches to keyboard mode', () => {
    root.setAttribute(MODALITY_ATTR, 'pointer');
    key({ key: 'Tab', shiftKey: true });
    expect(mode()).toBe('keyboard');
  });

  it.each([
    ['a letter', { key: 'a' }],
    ['a digit', { key: '1' }],
    ['?', { key: '?', shiftKey: true }],
    ['Shift alone', { key: 'Shift', shiftKey: true }],
    ['Control alone', { key: 'Control', ctrlKey: true }],
    ['Alt alone', { key: 'Alt', altKey: true }],
    ['Meta alone', { key: 'Meta', metaKey: true }],
    ['Ctrl+K', { key: 'k', ctrlKey: true }],
    ['Cmd+K', { key: 'k', metaKey: true }],
    ['Ctrl+Tab', { key: 'Tab', ctrlKey: true }],
    ['Alt+ArrowLeft', { key: 'ArrowLeft', altKey: true }],
    ['Cmd+Enter', { key: 'Enter', metaKey: true }],
    ['F5', { key: 'F5' }],
    ['Enter during IME composition', { key: 'Enter', isComposing: true }],
  ] as const)('%s leaves pointer mode as it is', (_name, init) => {
    root.setAttribute(MODALITY_ATTR, 'pointer');
    key(init);
    expect(mode()).toBe('pointer');
  });

  it('a component that stops the event still lets the mode switch (capture phase)', () => {
    const button = document.createElement('button');
    button.addEventListener('keydown', (e) => e.stopPropagation());
    button.addEventListener('pointerdown', (e) => e.stopPropagation());
    document.body.append(button);
    fireEvent.pointerDown(button, { pointerType: 'mouse' });
    expect(mode()).toBe('pointer');
    key({ key: 'Tab' }, button);
    expect(mode()).toBe('keyboard');
  });

  it('a key on a non-text control (button, checkbox, chip) switches as usual', () => {
    const button = document.createElement('button');
    const checkbox = Object.assign(document.createElement('input'), { type: 'checkbox' });
    document.body.append(button, checkbox);
    for (const el of [button, checkbox]) {
      root.setAttribute(MODALITY_ATTR, 'pointer');
      key({ key: ' ' }, el);
      expect(mode()).toBe('keyboard');
    }
  });

  it('markKeyboardModality switches to keyboard mode (used when j / k move focus) and moves no focus', () => {
    const button = document.createElement('button');
    document.body.append(button);
    button.focus();
    root.setAttribute(MODALITY_ATTR, 'pointer');
    markKeyboardModality();
    expect(mode()).toBe('keyboard');
    expect(button).toHaveFocus();
  });

  it('j and k alone never switch the mode (only a focus move does, in useRowNavigation)', () => {
    root.setAttribute(MODALITY_ATTR, 'pointer');
    key({ key: 'j' });
    key({ key: 'k' });
    expect(mode()).toBe('pointer');
  });

  it('cleanup removes both listeners', () => {
    uninstall?.();
    uninstall = null;
    fireEvent.pointerDown(document.body, { pointerType: 'mouse' });
    expect(mode()).toBeNull();
    root.setAttribute(MODALITY_ATTR, 'pointer');
    key({ key: 'Tab' });
    expect(mode()).toBe('pointer');
  });
});

describe('input modality: text fields', () => {
  function fields() {
    const text = document.createElement('input');
    const search = Object.assign(document.createElement('input'), { type: 'search' });
    const area = document.createElement('textarea');
    const select = document.createElement('select');
    const editable = document.createElement('div');
    editable.setAttribute('contenteditable', 'true');
    // happy-dom doesn't compute isContentEditable; browsers do. Mirror the attribute.
    Object.defineProperty(editable, 'isContentEditable', { value: true });
    const combobox = document.createElement('input');
    combobox.setAttribute('role', 'combobox'); // the command palette's search box
    document.body.append(text, search, area, select, editable, combobox);
    return [text, search, area, select, editable, combobox];
  }

  it.each(['Enter', ' ', 'Escape', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'Home', 'End', 'PageUp', 'PageDown'])(
    '%j typed in a text field leaves pointer mode as it is',
    (k) => {
      for (const el of fields()) {
        root.setAttribute(MODALITY_ATTR, 'pointer');
        key({ key: k }, el);
        expect(mode(), `${el.tagName} ${k}`).toBe('pointer');
      }
    },
  );

  it('Tab and Shift+Tab out of a text field switch to keyboard mode', () => {
    for (const el of fields()) {
      for (const shiftKey of [false, true]) {
        root.setAttribute(MODALITY_ATTR, 'pointer');
        key({ key: 'Tab', shiftKey }, el);
        expect(mode(), el.tagName).toBe('keyboard');
      }
    }
  });

  it('pure decision: modalityForKey', () => {
    const input = document.createElement('input');
    document.body.append(input);
    const ev = (init: KeyboardEventInit, target: EventTarget) => {
      const e = new KeyboardEvent('keydown', init);
      Object.defineProperty(e, 'target', { value: target });
      return e;
    };
    expect(modalityForKey(ev({ key: 'Enter' }, document.body))).toBe('keyboard');
    expect(modalityForKey(ev({ key: 'Enter' }, input))).toBeNull();
    expect(modalityForKey(ev({ key: 'Tab' }, input))).toBe('keyboard');
    expect(modalityForKey(ev({ key: 'k', ctrlKey: true }, document.body))).toBeNull();
  });
});

describe('input modality: in the app', () => {
  it('the InputModality component installs on mount and removes on unmount', async () => {
    uninstall?.();
    uninstall = null;
    const user = userEvent.setup();
    const { unmount } = render(<><InputModality /><button>Executed</button></>);
    const chip = document.querySelector('button')!;
    await user.click(chip);
    expect(chip).toHaveFocus();
    expect(mode()).toBe('pointer');
    await user.keyboard('x');
    expect(mode()).toBe('pointer');
    await user.keyboard('{Control>}k{/Control}');
    expect(mode()).toBe('pointer');
    await user.keyboard('{ArrowRight}');
    expect(mode()).toBe('keyboard');
    expect(chip).toHaveFocus(); // the mode never moves focus
    unmount();
    await user.click(document.body);
    expect(mode()).toBe('keyboard');
  });
});
