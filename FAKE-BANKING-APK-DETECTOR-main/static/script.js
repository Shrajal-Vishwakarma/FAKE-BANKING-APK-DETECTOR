function uploadAPK() {
    let fileInput = document.getElementById("apkfile").files[0];
    if (!fileInput) {
        alert("Please select an APK file first!");
        return;
    }

    let formData = new FormData();
    formData.append("apkfile", fileInput);

    fetch("/scan", {
        method: "POST",
        body: formData
    })
    .then(res => res.json())
    .then(data => {
        document.getElementById("response").innerText = JSON.stringify(data, null, 2);
    })
    .catch(err => console.error(err));
}
