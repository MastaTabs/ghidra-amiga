package hunk;

import java.util.ArrayList;
import java.util.List;

public class BinImage {

	private final List<Segment> segments;
	private final List<Segment> extraSegments;

	BinImage() {
		segments = new ArrayList<>();
		extraSegments = new ArrayList<>();
	}

	void addSegment(Segment seg) {
		seg.setId(segments.size());
		segments.add(seg);
	}
	
	void addExtraSegment(Segment seg) {
		extraSegments.add(seg);
	}

	public Segment[] getSegments() {
		return segments.toArray(Segment[]::new);
	}
	
	public Segment[] getExtraSegments() {
		return extraSegments.toArray(Segment[]::new);
	}
}
