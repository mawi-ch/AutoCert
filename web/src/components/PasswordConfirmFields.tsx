import { useEffect, useRef, useState } from "react";
import { Button } from "./ui/Button";
import { Eye, EyeOff } from "lucide-react";
import { useI18n } from "../i18n";
import { secretInputProps } from "../lib/noAutofill";

interface Props {
  value: string;
  onChange: (value: string) => void;
  placeholder: string;
  minLength?: number;
  className: string;
}

/** New password + repetition. A mismatch is reported via setCustomValidity so the form does not submit. */
export function PasswordConfirmFields({ value, onChange, placeholder, minLength, className }: Props) {
  const { t } = useI18n();
  const [repeat, setRepeat] = useState("");
  const [show, setShow] = useState(false);
  const [touched, setTouched] = useState(false);
  const repeatRef = useRef<HTMLInputElement>(null);
  const mismatch = repeat !== value;

  // Parents set value="" after success – then clear the repetition as well.
  useEffect(() => {
    if (value === "") {
      setRepeat("");
      setTouched(false);
    }
  }, [value]);
  useEffect(() => {
    repeatRef.current?.setCustomValidity(mismatch ? t("common.passwordMismatch") : "");
  }, [mismatch, t]);

  const type = show ? "text" : "password";
  return (
    <div className="grid gap-2 md:grid-cols-2">
      <div className="flex gap-2">
        <input
          type={type}
          {...secretInputProps}
          minLength={minLength}
          required
          aria-label={placeholder}
          placeholder={placeholder}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          className={`${className} min-w-0 flex-1`}
        />
        <Button
          variant="secondary"
          size="sm"
          className="shrink-0"
          type="button"
          onClick={() => setShow((s) => !s)}
          aria-label={show ? t("common.hidePassword") : t("common.showPassword")}
          aria-pressed={show}
        >
          {show ? <EyeOff className="w-4 h-4" aria-hidden="true" /> : <Eye className="w-4 h-4" aria-hidden="true" />}
        </Button>
      </div>
      <input
        ref={repeatRef}
        type={type}
        {...secretInputProps}
        required
        aria-label={t("common.passwordRepeat")}
        aria-invalid={touched && mismatch}
        aria-describedby={touched && mismatch ? "pw-mismatch" : undefined}
        placeholder={t("common.passwordRepeat")}
        value={repeat}
        onChange={(e) => setRepeat(e.target.value)}
        onBlur={() => setTouched(true)}
        className={`${className} w-full`}
      />
      {touched && mismatch && (
        <p id="pw-mismatch" role="alert" className="text-xs text-bad-ink md:col-span-2">
          {t("common.passwordMismatch")}
        </p>
      )}
    </div>
  );
}
