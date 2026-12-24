import { target } from "./util";
async function send() {
  await ethereum.request({ method: "eth_sendTransaction", params: [{ to: target }] });
}
