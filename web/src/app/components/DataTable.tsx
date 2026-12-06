import type { ReactNode } from "react";

export interface Column<T> {
  label: string;
  cell: (row: T) => ReactNode;
  className?: string;
}

/**
 * A plain table in the inventory's style. On phones each row becomes a block with the column
 * names beside the values (from data-label), so no table needs to scroll sideways.
 */
export function DataTable<T>({
  rows,
  columns,
  label,
  rowKey,
}: {
  rows: T[];
  columns: Column<T>[];
  label: string;
  rowKey: (row: T, i: number) => string | number;
}) {
  return (
    <div className="table-wrap">
      <table className="data" aria-label={label}>
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.label} scope="col" className={c.className}>
                {c.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={rowKey(r, i)}>
              {columns.map((c) => (
                <td key={c.label} data-label={c.label} className={c.className}>
                  <div className="cell">{c.cell(r)}</div>
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
