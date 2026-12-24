// The recipient comes from the URL -- tainted at the source module.
export const target = new URLSearchParams(location.search).get("to");
