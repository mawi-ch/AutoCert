import { useEffect, useRef, useState } from "react";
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

/** Neues Passwort + Wiederholung. Die Abweichung wird per setCustomValidity gemeldet, damit das Formular nicht absendet. */
export function PasswordConfirmFields({ value, onChange, placeholder, minLength, className }: Props) {
  const { t } = useI18n();
  const [repeat, setRepeat] = useState("");
  const [show, setShow] = useState(false);
  const [touched, setTouched] = useState(false);
  const repeatRef = useRef<HTMLInputElement>(null);
  const mismatch = repeat !== value;

  // Eltern setzen nach Erfolg value="" – dann auch die Wiederholung leeren.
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
    <div className="space-y-2">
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
        <button
          type="button"
          onClick={() => setShow((s) => !s)}
          aria-label={show ? t("common.hidePassword") : t("common.showPassword")}
          aria-pressed={show}
          className="shrink-0 px-3 rounded-xl border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
        >
          {show ? <EyeOff className="w-4 h-4" aria-hidden="true" /> : <Eye className="w-4 h-4" aria-hidden="true" />}
        </button>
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
        <p id="pw-mismatch" role="alert" className="text-xs text-rose-600 dark:text-rose-400">
          {t("common.passwordMismatch")}
        </p>
      )}
    </div>
  );
}
