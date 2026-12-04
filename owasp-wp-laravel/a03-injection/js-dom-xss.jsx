// ruleid: js-dom-xss
el.innerHTML = data.footer;
// ruleid: js-dom-xss
$('.result').html(response.message);
// ruleid: js-dom-xss
$list.append('<li>' + item.title + '</li>');
// ruleid: js-dom-xss
marker.bindPopup(feature.properties.title);
// ruleid: js-dom-xss
const Modal = ({ info }) => (
  <div className="footer" dangerouslySetInnerHTML={{ __html: info.footer }} />
);
// ok: js-dom-xss
el.textContent = data.footer;
// ok: js-dom-xss
el.innerHTML = '';
// ok: js-dom-xss
$list.append(node);
// ok: js-dom-xss
el.innerHTML = DOMPurify.sanitize(data.footer);
// ok: js-dom-xss
btn.innerHTML = ICON + '<span class="sr-only">Adres wissen</span>';
// ok: js-dom-xss
parentElement.innerHTML = elementClone.outerHTML;
// ok: js-dom-xss
const pin = leaflet.divIcon({ className: 'pin', html: MARKER_ICON_HTML });
// ruleid: js-dom-xss
container.insertAdjacentHTML('beforeend', renderItem(item));
// ruleid: js-dom-xss
document.write(params.get('ref'));
// ruleid: js-dom-xss
list.innerHTML += `<li>${result.title}</li>`;
// ruleid: js-dom-xss
node.outerHTML = response.html;
// ruleid: js-dom-xss
$('#results').prepend(`<p class="notice">${data.message}</p>`);
// ruleid: js-dom-xss
popup.setPopupContent('<strong>' + location.name + '</strong>');
// ruleid: js-dom-xss
const icon = L.divIcon({ className: 'pin', html: `<span>${cluster.getChildCount()}</span>` });
// ruleid: js-dom-xss
const Excerpt = ({ attributes }) => <RawHTML>{attributes.excerpt}</RawHTML>;
// ruleid: js-dom-xss
const Body = ({ post }) => <section dangerouslySetInnerHTML={{ __html: post.content.rendered }}></section>;
// ok: js-dom-xss
container.insertAdjacentHTML('beforeend', '<div class="spinner"></div>');
// ok: js-dom-xss
$('#results').append(`<p class="notice">Geen resultaten</p>`);
// ok: js-dom-xss
el.innerHTML = __('Laden...', 'owc');
// ok: js-dom-xss
const current = $('.result').html();
// ok: js-dom-xss
$('#results').append($('<li/>').text(item.title));
// ruleid: js-dom-xss
$('#results').append($('<li>' + item.title + '</li>'));
// ok: js-dom-xss
marker.bindPopup(DOMPurify.sanitize(feature.properties.description));
