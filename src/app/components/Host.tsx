import { Fragment } from "react";

/** A hostname or URL that may wrap, but only after dots and slashes, never mid-label. */
export function Host({ value }: { value: string }) {
  const parts = value.split(/(?<=[./])/);
  return (
    <>
      {parts.map((p, i) => (
        <Fragment key={i}>
          {p}
          {i < parts.length - 1 && <wbr />}
        </Fragment>
      ))}
    </>
  );
}
