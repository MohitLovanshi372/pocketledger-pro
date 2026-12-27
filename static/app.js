"use strict";
const login = document.querySelector("#login-method");
if (login) {
  const update = () => {
    const pin = login.value === "mpin";
    const input = document.querySelector("#credential");
    document.querySelector("#credential-label").textContent = pin ? "6-digit MPIN" : "Password";
    input.placeholder = pin ? "Enter your MPIN" : "Enter your password";
    input.inputMode = pin ? "numeric" : "text";
    input.maxLength = pin ? 6 : 128;
    input.pattern = pin ? "[0-9]{6}" : ".*";
    input.value = "";
  };
  login.addEventListener("change",update);
}
const target = document.querySelector("#reset-target");
if (target) {
  target.addEventListener("change", () => {
    const pin = target.value === "mpin";
    document.querySelector("#reset-label").firstChild.textContent = pin ? "New MPIN" : "New password";
    for (const id of ["#new-credential","#reset-confirm"]) {
      const input = document.querySelector(id);
      input.minLength = pin ? 6 : 10;
      input.maxLength = pin ? 6 : 128;
      input.inputMode = pin ? "numeric" : "text";
      input.pattern = pin ? "[0-9]{6}" : ".*";
      input.value = "";
    }
  });
}
const kind = document.querySelector("#entry-kind"), category = document.querySelector("#entry-category");
if (kind && category) {
  const update = () => {
    const current = category.value;
    for (const opt of category.options) {
      opt.hidden = opt.disabled = opt.dataset.kind !== kind.value;
    }
    if (category.selectedOptions[0]?.disabled || !current) {
      category.value = Array.from(category.options).find(opt => !opt.disabled).value;
    }
  };
  kind.addEventListener("change",update); update();
}
document.querySelectorAll("form[data-confirm]").forEach(form => form.addEventListener("submit",event => {
  if (!window.confirm(form.dataset.confirm)) event.preventDefault();
}));
