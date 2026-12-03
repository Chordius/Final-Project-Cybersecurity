(function () {
    'use strict';

    var input = document.getElementById('pdf');
    var dropzone = document.getElementById('dropzone');
    var picked = document.getElementById('file-picked');

    if (!input || !dropzone || !picked) {
        return;
    }

    function showFile(file) {
        if (!file) {
            picked.textContent = '';
            return;
        }
        var kb = (file.size / 1024).toFixed(1);
        picked.textContent = 'Selected: ' + file.name + ' (' + kb + ' KB)';
    }

    input.addEventListener('change', function () {
        showFile(input.files[0]);
    });

    dropzone.addEventListener('dragover', function (e) {
        e.preventDefault();
        dropzone.classList.add('dragover');
    });

    dropzone.addEventListener('dragleave', function () {
        dropzone.classList.remove('dragover');
    });

    dropzone.addEventListener('drop', function (e) {
        e.preventDefault();
        dropzone.classList.remove('dragover');
        if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
            input.files = e.dataTransfer.files;
            showFile(e.dataTransfer.files[0]);
        }
    });
})();
