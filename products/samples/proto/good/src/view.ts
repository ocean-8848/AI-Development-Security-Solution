const mapKey = import.meta.env.VITE_MAP_STYLE; // public by design, not a secret
export const show = (el: HTMLElement, answer: string) => { el.innerHTML = ""; el.textContent = `${mapKey}: ${answer}`; };
