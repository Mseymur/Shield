import React, { forwardRef } from 'react';

const CODE_LENGTH = 6;

// One real input (so paste, SMS/authenticator autofill and screen readers work),
// drawn as six cells. Non-digits are stripped as the user types or pastes.
const CodeField = forwardRef(({ id, value, onChange, onComplete, invalid = false, disabled = false, describedBy }, ref) => {
  const handleChange = (e) => {
    const digits = e.target.value.replace(/\D/g, '').slice(0, CODE_LENGTH);
    onChange(digits);
    if (digits.length === CODE_LENGTH && onComplete) onComplete(digits);
  };

  const cells = Array.from({ length: CODE_LENGTH }, (_, i) => (
    <span key={i} className={i === Math.min(value.length, CODE_LENGTH - 1) ? 'is-active' : undefined}>
      {value[i] || ''}
    </span>
  ));

  return (
    <div className="code-field">
      <input
        ref={ref}
        id={id}
        type="text"
        inputMode="numeric"
        autoComplete="one-time-code"
        pattern="[0-9]*"
        maxLength={CODE_LENGTH}
        value={value}
        onChange={handleChange}
        disabled={disabled}
        aria-invalid={invalid || undefined}
        aria-describedby={describedBy}
      />
      <div className="code-cells" aria-hidden="true">{cells}</div>
    </div>
  );
});

CodeField.displayName = 'CodeField';

export { CODE_LENGTH };
export default CodeField;
