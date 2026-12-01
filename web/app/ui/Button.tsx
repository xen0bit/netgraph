import type { ButtonHTMLAttributes, ComponentChildren } from "preact";
import { Icon, type IconName } from "./icons";

type Variant = "primary" | "secondary" | "ghost" | "danger";

type ButtonProps = Omit<ButtonHTMLAttributes<HTMLButtonElement>, "size" | "icon"> & {
  variant?: Variant;
  size?: "sm" | "md";
  icon?: IconName;
  children?: ComponentChildren;
};

export function Button({ variant = "secondary", size = "md", icon, children, class: cls, type = "button", ...rest }: ButtonProps) {
  return (
    <button {...rest} type={type} class={`btn btn-${variant} btn-${size}${cls ? ` ${cls}` : ""}`}>
      {icon && <Icon name={icon} size={size === "sm" ? 14 : 16} />}
      {children !== undefined && <span>{children}</span>}
    </button>
  );
}

// IconButton has no text, so its label is required: it's the button's name.
type IconButtonProps = Omit<ButtonHTMLAttributes<HTMLButtonElement>, "icon" | "label"> & {
  icon: IconName;
  label: string;
  variant?: Variant;
};

export function IconButton({ icon, label, variant = "ghost", class: cls, type = "button", ...rest }: IconButtonProps) {
  return (
    <button {...rest} type={type} class={`btn btn-${variant} btn-icon${cls ? ` ${cls}` : ""}`} aria-label={label} title={label}>
      <Icon name={icon} />
    </button>
  );
}
