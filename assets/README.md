Optional self-hosted dependency location.

To avoid loading node-forge from a CDN, download the official node-forge 1.3.1 browser bundle from its npm package, place `forge.min.js` here, and change the script tag in index.html to:

<script defer src="./assets/forge.min.js"></script>

Keep the upstream licensing notices with the redistributed library. The provided project currently uses the pinned jsDelivr CDN dependency.
