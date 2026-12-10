package hub

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"sync"
)

var (
	iconMu    sync.Mutex
	iconCache = map[int][]byte{}
)

// iconPNG is the home-screen icon: a dark green square with a white check
// mark, drawn here so the hub embeds no binary files.
func iconPNG(size int) []byte {
	iconMu.Lock()
	defer iconMu.Unlock()
	if b, ok := iconCache[size]; ok {
		return b
	}
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	bg := color.RGBA{0x1f, 0x5f, 0x4a, 0xff}
	fg := color.RGBA{0xff, 0xff, 0xff, 0xff}
	f := float64(size)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			img.Set(x, y, bg)
			// A check mark: two thick strokes.
			px, py := float64(x)/f, float64(y)/f
			if onSegment(px, py, 0.25, 0.52, 0.43, 0.70, 0.06) || onSegment(px, py, 0.43, 0.70, 0.76, 0.32, 0.06) {
				img.Set(x, y, fg)
			}
		}
	}
	var buf bytes.Buffer
	png.Encode(&buf, img)
	iconCache[size] = buf.Bytes()
	return buf.Bytes()
}

// onSegment: the point is within w of the segment (x1,y1)-(x2,y2).
func onSegment(px, py, x1, y1, x2, y2, w float64) bool {
	dx, dy := x2-x1, y2-y1
	t := ((px-x1)*dx + (py-y1)*dy) / (dx*dx + dy*dy)
	if t < 0 {
		t = 0
	} else if t > 1 {
		t = 1
	}
	cx, cy := x1+t*dx-px, y1+t*dy-py
	return cx*cx+cy*cy <= w*w
}
