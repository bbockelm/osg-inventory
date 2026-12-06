export type Option = string | { value: string; label: string };

/** A filter select whose first option ("all" by default) means no filter. */
export function Select({
  name,
  label,
  value,
  options,
  allLabel = "all",
}: {
  name: string;
  label: string;
  value?: string;
  options: Option[];
  allLabel?: string;
}) {
  const opts = options.map((o) => (typeof o === "string" ? { value: o, label: o } : o));
  // A value from the URL that is not among the options still shows, so the form says what is applied.
  if (value && !opts.some((o) => o.value === value)) opts.push({ value, label: value });
  return (
    <label>
      {label}
      <select name={name} defaultValue={value ?? ""}>
        <option value="">{allLabel}</option>
        {opts.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </label>
  );
}

export function TextField({
  name,
  label,
  value,
  placeholder,
  size = 24,
}: {
  name: string;
  label: string;
  value?: string;
  placeholder?: string;
  size?: number;
}) {
  return (
    <label>
      {label}
      <input
        type="text"
        name={name}
        defaultValue={value ?? ""}
        placeholder={placeholder}
        size={size}
        autoComplete="off"
        spellCheck={false}
      />
    </label>
  );
}
