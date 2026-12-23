export function milliunits(text: string) {
  const parts = /^(\d{1,13})(?:\.(\d{1,3}))?$/.exec(text.trim());
  if (!parts) return null;
  const value = Number(parts[1] + (parts[2] ?? '').padEnd(3, '0'));
  return Number.isSafeInteger(value) && value > 0 ? value : null;
}

export function money(value: number | null) {
  if (value === null) return 'Unconfirmed';
  const digits = Math.abs(value).toString().padStart(4, '0');
  const fraction = digits.slice(-3).replace(/0$/, '');
  return (value < 0 ? '−$' : '$') + Number(digits.slice(0, -3)).toLocaleString('en-US')
    + (fraction === '00' ? '' : '.' + fraction);
}
