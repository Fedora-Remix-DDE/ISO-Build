# Recorded installed-system greeter frame

`003-ddm-login-01.png` is an unmodified frame from the failed
`uefi-luks-btrfs-small` canary in ISO-Build run `50642129639` (artifact
`ISO-installation-evidence-uefi-luks-btrfs-small-50642129639-1`). It shows the
real Treeland/DDM login screen for `vmtest` with the password field and
“Please enter password” hint.

Tesseract 5.5.5 at the original 1280×800 resolution misread the tiny hint as
`eave ener passa` and never located the password control. Upscaling the frame
before OCR reliably reads the hint on both the older black-background fixture
and this newer wallpaper-background frame.

The regression test runs OCR on this real frame and verifies that the password
control geometry is recovered and temporary OCR files are removed.
