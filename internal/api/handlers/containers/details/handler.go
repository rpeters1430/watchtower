package details

import (
	"context"
	"fmt"
	"time"

	"github.com/distribution/reference"
	"github.com/gofiber/fiber/v3"
	"github.com/rs/zerolog"

	registryConfig "github.com/nicholas-fedor/watchtower/internal/config/registry"
	"github.com/nicholas-fedor/watchtower/pkg/container"
	"github.com/nicholas-fedor/watchtower/pkg/registry/auth"
	"github.com/nicholas-fedor/watchtower/pkg/registry/tags"
	"github.com/nicholas-fedor/watchtower/pkg/types"
)

// ContainerDetails holds detailed information about a single watched container.
type ContainerDetails struct {
	// Name is the container name.
	Name string `json:"name"`
	// Image is the image reference with tag.
	Image string `json:"image"`
	// ImageID is the local image config ID (sha256:...).
	ImageID string `json:"image_id"`
	// Digest is the registry manifest digest (sha256:...).
	Digest string `json:"digest"`
	// Running indicates whether the container is currently running.
	Running bool `json:"running"`
	// Watchtower indicates whether this is the Watchtower container itself.
	Watchtower bool `json:"watchtower"`
	// MonitorOnly indicates whether the container is in monitor-only mode.
	MonitorOnly bool `json:"monitor_only"`
	// NoPull indicates whether image pulling is disabled for this container.
	NoPull bool `json:"no_pull"`
	// Enabled indicates whether the container is enabled for watching.
	Enabled bool `json:"enabled"`
	// Stale indicates whether the container's image is outdated.
	Stale bool `json:"stale"`
	// Scope is the monitoring scope of the container.
	Scope string `json:"scope"`
	// Policy is the active per-container update policy ("auto", "monitor_only", "pinned", "update").
	Policy string `json:"policy,omitempty"`
	// ComposeProject is the Docker Compose project name if managed by Compose.
	ComposeProject string `json:"compose_project,omitempty"`
	// ComposeService is the Docker Compose service name if managed by Compose.
	ComposeService string `json:"compose_service,omitempty"`
	// Health is the Docker healthcheck status (healthy, unhealthy, starting, none).
	Health string `json:"health,omitempty"`
	// Source is the OCI source repository URL or release notes link.
	Source string `json:"source,omitempty"`
	// IsVersioned indicates whether the container's image uses a versioned tag rather than "latest".
	IsVersioned bool `json:"is_versioned,omitempty"`
	// NewerVersionTag is the highest available version tag if a newer version is released.
	NewerVersionTag string `json:"newer_version_tag,omitempty"`
	// AvailableVersions lists newer matching version tags for this container.
	AvailableVersions []string `json:"available_versions,omitempty"`
}

// GetFunc returns detailed container status for all watched containers.
type GetFunc func(ctx context.Context, name, image string) ([]ContainerDetails, error)

// Handler serves the /v1/containers/details endpoint.
type Handler struct {
	log *zerolog.Logger

	getDetails GetFunc
	Path       string
}

// New creates a new container details handler backed by the given function.
//
// Parameters:
//   - getDetails: Function that returns detailed container information.
func New(log *zerolog.Logger, getDetails GetFunc) *Handler {
	if log == nil {
		nop := zerolog.Nop()
		log = &nop
	}

	return &Handler{
		log:        log,
		getDetails: getDetails,
		Path:       "/v1/containers/details",
	}
}

// Handle responds with detailed container information as JSON.
//
//	@Summary		Detailed container status
//	@Description	Returns detailed information about each watched container, including running state, image identity, and configuration flags. Optionally filter by container name or image name.
//	@Tags			containers
//	@Accept			json
//	@Produce		json
//	@Param			name	query		string					false	"Filter by container name (exact match)"
//	@Param			image	query		string					false	"Filter by image name (exact match)"
//	@Success		200		{object}	map[string]interface{}	"Container details with count and timestamp"
//	@Failure		500		{string}	string					"Failed to get container details"
//	@Failure		401		{string}	string					"Missing or invalid API token"
//	@Security		BearerAuth
//	@Router			/v1/containers/details [get]
func (h *Handler) Handle(c fiber.Ctx) error {
	h.log.Debug().
		Str("method", c.Method()).
		Str("path", c.Path()).
		Str("notify", "no").
		Msg("Received HTTP API container details request")

	nameFilter := c.Query("name")
	imageFilter := c.Query("image")

	details, err := h.getDetails(c.Context(), nameFilter, imageFilter)
	if err != nil {
		h.log.Error().
			Err(err).
			Str("notify", "no").
			Msg("Failed to get container details for API")

		sendErr := c.Status(fiber.StatusInternalServerError).
			SendString("failed to get container details")
		if sendErr != nil {
			return fmt.Errorf("failed to send error response: %w", sendErr)
		}

		return nil
	}

	err = c.Status(fiber.StatusOK).JSON(fiber.Map{
		"containers":  details,
		"count":       len(details),
		"timestamp":   time.Now().UTC().Format(time.RFC3339),
		"api_version": "v1",
	})
	if err != nil {
		return fmt.Errorf("failed to send JSON response: %w", err)
	}

	return nil
}

// GetContainerDetails fetches detailed information for all watched containers,
// optionally filtered by container name or image name.
//
// Parameters:
//   - ctx: Context for the Docker API call.
//   - client: Docker client.
//   - filter: Container filter function.
//   - nameFilter: Exact container name to filter by, or empty for no filter.
//   - imageFilter: Exact image name to filter by, or empty for no filter.
//   - params: Update parameters for computing per-container effective flags.
//
// Returns:
//   - []ContainerDetails: Detailed information for each matching container.
//   - error: Non-nil if listing containers fails.
func GetContainerDetails(
	ctx context.Context,
	client container.Client,
	filter types.Filter,
	nameFilter,
	imageFilter string,
	params types.UpdateParams,
) ([]ContainerDetails, error) {
	return GetContainerDetailsWithTagLookup(ctx, client, filter, nameFilter, imageFilter, params, nil)
}

// GetContainerDetailsWithTagLookup allows callers to supply a registry tag lookup.
// A nil lookup uses the normal registry client.
func GetContainerDetailsWithTagLookup(
	ctx context.Context,
	client container.Client,
	filter types.Filter,
	nameFilter, imageFilter string,
	params types.UpdateParams,
	lookup func(context.Context, types.Container) ([]string, error),
) ([]ContainerDetails, error) {
	if lookup == nil {
		lookup = lookupRegistryTags
	}

	var list []types.Container

	var err error

	if filter != nil {
		list, err = client.ListContainers(ctx, filter)
	} else {
		list, err = client.ListContainers(ctx)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to list containers: %w", err)
	}

	details := make([]ContainerDetails, 0, len(list))

	for _, c := range list {
		if nameFilter != "" && c.Name() != nameFilter {
			continue
		}

		if imageFilter != "" && c.ImageName() != imageFilter {
			continue
		}

		rawEnabled, hasLabel := c.Enabled()

		var enabled bool
		if !hasLabel {
			enabled = !params.LabelEnable
		} else {
			enabled = rawEnabled
		}

		scope, _ := c.Scope()

		policy := "auto"

		if params.ContainerOverrides != nil {
			if p, ok := params.ContainerOverrides[c.Name()]; ok && p != "" {
				policy = p
			}
		}

		composeProject, _ := c.GetLabel("com.docker.compose.project")
		composeService, _ := c.GetLabel("com.docker.compose.service")

		var health string
		if cInfo := c.ContainerInfo(); cInfo != nil && cInfo.State != nil && cInfo.State.Health != nil {
			health = string(cInfo.State.Health.Status)
		}

		var source string

		info := c.ImageInfo()
		if info != nil && info.Config != nil && info.Config.Labels != nil {
			source = info.Config.Labels["org.opencontainers.image.source"]
			if source == "" {
				source = info.Config.Labels["org.opencontainers.image.url"]
			}
		}

		containerDetails := ContainerDetails{
			Name:           c.Name(),
			Image:          c.ImageName(),
			ImageID:        string(c.ImageID()),
			Running:        c.IsRunning(),
			Watchtower:     c.IsWatchtower(),
			MonitorOnly:    c.IsMonitorOnly(params),
			NoPull:         c.IsNoPull(params),
			Enabled:        enabled,
			Stale:          c.IsStale(),
			Scope:          scope,
			Policy:         policy,
			ComposeProject: composeProject,
			ComposeService: composeService,
			Health:         health,
			Source:         source,
		}

		if info != nil {
			containerDetails.Digest = container.ExtractImageDigest(info.RepoDigests, containerDetails.Image)
		}

		// Detect versioned tags and check for newer versions if applicable.
		if tagged, ok := parseTaggedImage(c.ImageName()); ok {
			currentTag := tagged.Tag()
			if tags.IsVersioned(currentTag) {
				containerDetails.IsVersioned = true

				const tagLookupTimeout = 2 * time.Second
				fetchCtx, cancelFetch := context.WithTimeout(ctx, tagLookupTimeout)
				tagList, err := lookup(fetchCtx, c)
				cancelFetch()

				if err == nil {
					newer := tags.FindNewerVersions(currentTag, tagList)
					if len(newer) > 0 {
						containerDetails.NewerVersionTag = newer[0]
						containerDetails.AvailableVersions = newer
					}
				}
			}
		}

		details = append(details, containerDetails)
	}

	return details, nil
}

// lookupRegistryTags fetches the available tags from the container's registry.
func lookupRegistryTags(ctx context.Context, c types.Container) ([]string, error) {
	nopLog := zerolog.Nop()

	result, err := tags.FetchTags(ctx, &nopLog, c, "", auth.NewAuthClient(nil, registryConfig.Registry{}), registryConfig.Registry{})
	if err != nil {
		return nil, fmt.Errorf("failed to look up registry tags: %w", err)
	}

	return result, nil
}

// parseTaggedImage extracts reference.NamedTagged from an image name.
func parseTaggedImage(imageName string) (reference.NamedTagged, bool) {
	ref, err := reference.ParseNormalizedNamed(imageName)
	if err != nil {
		return nil, false
	}

	tagged, ok := ref.(reference.NamedTagged)

	return tagged, ok
}
