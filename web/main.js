(function () {
  var url = (window.CODEGUARDIAN_APP_URL || "").replace(/\/+$/, "");
  var loading = document.getElementById("loading");

  if (!url) {
    loading.hidden = true;
    loading.style.display = "none";
    document.getElementById("setup").hidden = false;
    return;
  }

  var link = document.getElementById("open-tab");
  link.href = url;
  link.hidden = false;

  var frame = document.getElementById("frame");
  frame.addEventListener("load", function () {
    loading.style.display = "none";
    frame.style.display = "block";
  });
  // embed=true hides Streamlit Cloud's own toolbar/footer inside the frame
  frame.src = url + "/?embed=true&embed_options=dark_theme";
})();
