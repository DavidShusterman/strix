import DOMPurify from "dompurify";

function domCases(el, name, html) {
  // ruleid: 8200.javascript.dom-html-sink-dynamic
  el.innerHTML = "<b>" + name + "</b>";
  // ruleid: 8200.javascript.dom-html-sink-dynamic
  document.getElementById("out").innerHTML = html;
  // ruleid: 8200.javascript.dom-html-sink-dynamic
  el.outerHTML = `<div class="card">${name}</div>`;
  // ruleid: 8200.javascript.dom-html-sink-dynamic
  el.insertAdjacentHTML("beforeend", "<li>" + name + "</li>");
  // ok: 8200.javascript.dom-html-sink-dynamic
  el.innerHTML = "";
  // ok: 8200.javascript.dom-html-sink-dynamic
  el.innerHTML = "<b>static</b>";
  // ok: 8200.javascript.dom-html-sink-dynamic
  el.innerHTML = `<div class="spinner"></div>`;
  // ok: 8200.javascript.dom-html-sink-dynamic
  el.innerHTML = DOMPurify.sanitize(html);
  // ok: 8200.javascript.dom-html-sink-dynamic
  el.textContent = name;
}

function writeCases(name) {
  // ruleid: 8200.javascript.document-write-dynamic
  document.write("<h1>" + name + "</h1>");
  // ruleid: 8200.javascript.document-write-dynamic
  document.write(location.hash.slice(1));
  // ruleid: 8200.javascript.document-write-dynamic
  document.writeln(`<p>${name}</p>`);
  // ok: 8200.javascript.document-write-dynamic
  document.write("<p>loading</p>");
  // ok: 8200.javascript.document-write-dynamic
  document.writeln(`<p>static</p>`);
  // ok: 8200.javascript.document-write-dynamic
  console.log(name);
}

export function Comment({ comment, post, schema }) {
  // ruleid: 8200.javascript.react-dangerouslysetinnerhtml-dynamic
  const a = <p dangerouslySetInnerHTML={{ __html: comment.body }} />;
  // ruleid: 8200.javascript.react-dangerouslysetinnerhtml-dynamic
  const b = <div className="post" dangerouslySetInnerHTML={{ __html: marked(post.markdown) }}></div>;
  // ruleid: 8200.javascript.react-dangerouslysetinnerhtml-dynamic
  const c = <span dangerouslySetInnerHTML={{ __html: `<b>${comment.author}</b>` }} />;
  // ruleid: 8200.javascript.react-dangerouslysetinnerhtml-dynamic
  const d = React.createElement("div", { dangerouslySetInnerHTML: { __html: comment.body } });
  // ok: 8200.javascript.react-dangerouslysetinnerhtml-dynamic
  const e = <p dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(comment.body) }} />;
  // ok: 8200.javascript.react-dangerouslysetinnerhtml-dynamic
  const f = <p dangerouslySetInnerHTML={{ __html: "&copy; 2026 Example" }} />;
  // ok: 8200.javascript.react-dangerouslysetinnerhtml-dynamic
  const g = <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(schema) }} />;
  // ok: 8200.javascript.react-dangerouslysetinnerhtml-dynamic
  const h = <style dangerouslySetInnerHTML={{ __html: `.a { color: red; }` }} />;
  // ok: 8200.javascript.react-dangerouslysetinnerhtml-dynamic
  const i = <p>{comment.body}</p>;
  return <div>{a}{b}{c}{d}{e}{f}{g}{h}{i}</div>;
}
